//! What a person decides about others stays between their own devices (PRD §12.9, §3.3): the identity
//! journal, which the server serves to everybody they share a space with, says of a consent statement
//! only that there is one. Their devices learn what it says from one another, and one that cannot
//! still comes to the same rules, by the ways that the person is told of.
mod common;

use common::broker::JournalPage;
use common::consent::{
    as_it_reads, blocks, comes_to_refuse, decided, denies, lifting, manifest, no_longer_refuses,
    note_to_self, online, refuses, submits,
};
use common::recovery::{signed, with_code};
use common::{Member, NewDevice, Pki, SqliteBroker, WAIT, eventually, introduce, join};
use rtk_crypto::{KeyClass, SeededRng, SigningKey, X25519Secret};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_identity::{
    ControllerRecovery, IdentityEvent, IdentityRecord, RecoveredControllers, RecoveryCode,
    RecoveryKeyRotation, SpentCode,
};
use rtk_proto::{
    Admitter, AuthorityEvent, BridgeTarget, ConsentManifest, ConsentOpening, ConsentRule,
    ControlPayload, ControllerSet, ControllerStatement, ControllerStatementBody, DeviceCertificate,
    KeyMaterial, Payload, PrincipalKind, SignedControllerStatement,
};
use rtk_sdk::{BackupPlan, BrokerClient, ChainEntry, ConsentRefused, ControllerWrite, SdkError};
use rtk_types::{
    ClientClass, DurationMs, HasOutcome, KeyCustody, Outcome, PrincipalId, RegistrationId, Seq,
    SpaceId,
};
use std::sync::Arc;

/// A person with two devices, whose journal the server keeps.
struct Two {
    pki: Pki,
    broker: SqliteBroker,
    desk: Member,
    phone: Member,
    d: BrokerClient,
    p: BrokerClient,
}

impl Two {
    async fn new(seed: u64) -> Self {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        broker.serve_journal_pages(JournalPage::Kept);
        let mut desk = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let phone = desk.link_device(&pki, seed + 1).await;
        introduce(&desk, &phone).await;
        let (d, p) = (online(&broker, &desk).await, online(&broker, &phone).await);
        Self {
            pki,
            broker,
            desk,
            phone,
            d,
            p,
        }
    }

    async fn note_to_self(&self) -> SpaceId {
        note_to_self(&self.pki, &self.desk, &self.d, &self.phone).await
    }

    /// Both devices read the journal, and hold the same rules after it.
    async fn agree(&self) -> Vec<ConsentRule> {
        self.desk.endpoint.sync_identity(&self.d).await.unwrap();
        self.phone.endpoint.sync_identity(&self.p).await.unwrap();
        let rules = sorted(&self.desk).await;
        assert_eq!(rules, sorted(&self.phone).await);
        rules
    }

    async fn close(self) {
        self.d.close().await;
        self.p.close().await;
    }
}

/// The rules in force, in an order that says nothing: devices add blocks in the order they hear of
/// them.
async fn sorted(device: &Member) -> Vec<ConsentRule> {
    let mut rules = manifest(device).await.rules;
    rules.sort_by_key(|rule| rtk_codec::to_vec(rule).unwrap());
    rules
}

fn person(id: u8) -> PrincipalId {
    PrincipalId::from_bytes([id; 16])
}

/// The next version of what `device` holds, with `extra`.
async fn based(device: &Member, extra: &[ConsentRule]) -> ControllerStatementBody {
    let mut next = manifest(device).await;
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.extend_from_slice(extra);
    ControllerStatementBody::ConsentReplace(next)
}

/// A start of the rules anew after the statement `follows`, with `rules`.
fn reset(
    device: &Member,
    follows: Option<[u8; 32]>,
    rules: &[ConsentRule],
) -> ControllerStatementBody {
    ControllerStatementBody::ConsentReset {
        follows,
        manifest: ConsentManifest {
            principal: device.principal,
            version: 1,
            base_version: None,
            rules: rules.to_vec(),
            issued_at: device.endpoint.now(),
        },
    }
}

/// A start anew behind what `device` has read of the journal.
async fn reset_now(device: &Member, rules: &[ConsentRule]) -> SignedControllerStatement {
    let last = device.endpoint.last_consent_statement().await.unwrap();
    decided(device, reset(device, last, rules))
}

fn journals(broker: &SqliteBroker, statement: &SignedControllerStatement) {
    let event = AuthorityEvent::ControllerSetChange(statement.closed());
    broker.keep_event(event).unwrap();
}

fn holds(bytes: &[u8], who: PrincipalId) -> bool {
    bytes.windows(16).any(|part| part == who.as_bytes())
}

/// Whatever is decided, the journal has an entry of the same size, which names nobody. A statement
/// that says it in the open goes nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_journal_says_only_that_something_was_decided() {
    let two = Two::new(8_401).await;
    let (desk, d) = (&two.desk, &two.d);
    let [bob, carol] = [51, 52].map(person);
    blocks(desk, bob).await;
    blocks(desk, carol).await;
    let lift = lifting(desk, bob).await;
    submits(desk, d, lift.clone()).await;
    submits(desk, d, decided(desk, based(desk, &[]).await)).await;
    let opt_in = ControllerStatementBody::BridgeOptIn {
        target: BridgeTarget::Attachment(RegistrationId::from_bytes([53; 16])),
        space: None,
        expiry: two.pki.now().saturating_add(DurationMs::from_days(3)),
    };
    submits(desk, d, decided(desk, opt_in)).await;
    submits(desk, d, reset_now(desk, &denies(bob)).await).await;
    assert!(refuses(desk, bob).await);

    let journal = two.broker.journal();
    let sizes: Vec<_> = journal
        .iter()
        .map(|entry| rtk_codec::to_vec(&entry.event).unwrap().len())
        .collect();
    assert_eq!(sizes, vec![sizes[0]; 4]);
    let served = rtk_codec::to_vec(&journal).unwrap();
    for who in [bob, carol, person(53)] {
        assert!(!holds(&served, who));
    }
    // Nor does a device pass on more to whoever it hands the journal to.
    let notices = desk.endpoint.identity_notices().await.unwrap();
    let given = rtk_codec::to_vec(&notices).unwrap();
    assert!(!holds(&given, bob) && !holds(&given, carol));

    let said = decided(desk, based(desk, &denies(carol)).await);
    let refused = async |statement| {
        let written = desk.endpoint.submit_controller_statement(d, statement);
        match written.await {
            Err(SdkError::Consent(why)) => why,
            other => panic!("{other:?}"),
        }
    };
    let open = as_it_reads(desk, said.statement.body.opened().clone());
    assert_eq!(refused(open).await, ConsentRefused::Readable);
    assert_eq!(refused(said.closed()).await, ConsentRefused::Closed);
    assert_eq!(two.broker.journal().len(), 4);
    two.close().await;
}

/// One device is away while a block is lifted, one is linked afterwards. Both come to know, and one
/// that is let into the note-to-self late asks for what was said there before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_that_were_not_there_learn_what_was_decided() {
    let mut two = Two::new(8_411).await;
    let notes = two.note_to_self().await;
    let [bob, carol] = [54, 55].map(person);
    for who in [bob, carol] {
        blocks(&two.desk, who).await;
        comes_to_refuse(&two.phone, who).await;
    }
    two.p.close().await;
    submits(&two.desk, &two.d, lifting(&two.desk, bob).await).await;
    assert!(refuses(&two.phone, bob).await);
    two.p = online(&two.broker, &two.phone).await;
    no_longer_refuses(&two.phone, bob).await;
    assert!(refuses(&two.phone, carol).await);
    assert!(!two.agree().await.contains(&denies(bob)[0]));

    let tablet = two.desk.link_device(&two.pki, 8_413).await;
    introduce(&two.desk, &tablet).await;
    two.phone.facts = tablet.facts.clone();
    introduce(&two.phone, &tablet).await;
    let t = online(&two.broker, &tablet).await;
    // It reads the journal first, and cannot tell what it means.
    tablet.endpoint.sync_identity(&t).await.unwrap();
    let last = tablet.endpoint.last_consent_statement().await.unwrap();
    let wide = based(&tablet, &[]).await;
    let written = tablet
        .endpoint
        .submit_controller_statement(&t, decided(&tablet, wide))
        .await;
    let Err(SdkError::Consent(ConsentRefused::Unread { follows })) = written else {
        panic!("{written:?}");
    };
    assert_eq!(follows, last);
    // A block that its person makes meanwhile holds, and does not stand in the way of the rest.
    let dave = person(56);
    blocks(&tablet, dave).await;
    join(&two.pki, &two.desk, &two.d, &tablet, notes).await;
    tablet.endpoint.sync_identity(&t).await.unwrap();
    comes_to_refuse(&tablet, carol).await;
    comes_to_refuse(&two.desk, dave).await;
    let rules = sorted(&two.desk).await;
    eventually(&tablet.endpoint, || async {
        sorted(&tablet).await == rules
    })
    .await;
    t.close().await;
    two.close().await;
}

/// Without a note-to-self no device says anything to another. The refusal names what the person can do,
/// and each of it works: carry the signed text over, or start anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_ways_out_of_a_statement_that_a_device_cannot_read() {
    let two = Two::new(8_421).await;
    let bob = person(57);
    let first = decided(&two.desk, based(&two.desk, &denies(bob)).await);
    submits(&two.desk, &two.d, first.clone()).await;
    let phone = &two.phone.endpoint;
    phone.sync_identity(&two.p).await.unwrap();
    assert!(!refuses(&two.phone, bob).await);
    let next = decided(&two.phone, based(&two.phone, &[]).await);
    let refused = phone
        .submit_controller_statement(&two.p, next)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
    let why = refused.explanation().unwrap();
    let named = serde_json::to_string(&Some(first.digest().unwrap())).unwrap();
    assert!(why.contains(&format!("`\"follows\":{named}`")), "{why}");
    assert!(why.contains("signed text of that change"), "{why}");
    assert_eq!(two.broker.journal().len(), 1, "nothing was journaled");

    // The text of the first change, given to this device too.
    submits(&two.phone, &two.p, first).await;
    assert!(refuses(&two.phone, bob).await);
    let carol = person(58);
    let second = decided(&two.phone, based(&two.phone, &denies(carol)).await);
    submits(&two.phone, &two.p, second).await;

    // Now the desk cannot read, and its person starts anew there, with other rules.
    two.desk.endpoint.sync_identity(&two.d).await.unwrap();
    let dave = person(59);
    let anew = reset_now(&two.desk, &denies(dave)).await;
    submits(&two.desk, &two.d, anew.clone()).await;
    submits(&two.phone, &two.p, anew.clone()).await;
    let rules = two.agree().await;
    assert_eq!(rules.len(), 2);
    assert!(refuses(&two.phone, dave).await);
    // They go on from the same number, whatever each had counted before.
    let version = manifest(&two.desk).await.version;
    assert_eq!(version, manifest(&two.phone).await.version);
    let third = decided(&two.desk, based(&two.desk, &denies(bob)).await);
    submits(&two.desk, &two.d, third.clone()).await;
    submits(&two.phone, &two.p, third).await;
    assert!(two.agree().await.contains(&denies(bob)[0]));
    // What the reset ended stays ended, also for a device that hears of it only now.
    let openings = two.phone.endpoint.consent_openings().await.unwrap();
    two.desk
        .endpoint
        .take_consent_openings(openings)
        .await
        .unwrap();
    assert!(!two.agree().await.contains(&denies(carol)[0]));
    two.close().await;
}

/// A statement was made from what the one before it said. A device that can read only the later one
/// waits with it, and then follows both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_statement_waits_for_the_one_before_it() {
    let two = Two::new(8_491).await;
    let desk = &two.desk;
    let [bob, carol] = [74, 75].map(person);
    let first = decided(desk, based(desk, &denies(bob)).await);
    submits(desk, &two.d, first.clone()).await;
    let second = decided(desk, based(desk, &denies(carol)).await);
    submits(desk, &two.d, second.clone()).await;
    let phone = &two.phone;
    phone.endpoint.sync_identity(&two.p).await.unwrap();
    for (statement, follows) in [(&second, false), (&first, true)] {
        let opening = vec![opening(statement)];
        phone.endpoint.take_consent_openings(opening).await.unwrap();
        assert_eq!(refuses(phone, bob).await, follows);
        assert_eq!(refuses(phone, carol).await, follows);
    }
    two.agree().await;
    two.close().await;
}

/// Whether a start anew counts follows from the journal alone, so a device that can read what came
/// before it and one that cannot judge it alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_anew_counts_only_behind_the_last_statement() {
    let two = Two::new(8_431).await;
    let desk = &two.desk;
    let [bob, carol, dave] = [61, 62, 63].map(person);
    let left_lying = decided(desk, reset(desk, None, &denies(bob)));
    // Only the desk can read this one, and it is what comes last.
    submits(
        desk,
        &two.d,
        decided(desk, based(desk, &denies(carol)).await),
    )
    .await;
    let write = desk
        .endpoint
        .submit_controller_statement(&two.d, left_lying.clone())
        .await;
    assert_eq!(write.unwrap_err().outcome(), Outcome::CasConflict);

    // A server journals it all the same, and both are given what it says.
    journals(&two.broker, &left_lying);
    for device in [desk, &two.phone] {
        let opening = opening(&left_lying);
        let taken = device.endpoint.take_consent_openings(vec![opening]);
        taken.await.unwrap();
    }
    two.phone.endpoint.sync_identity(&two.p).await.unwrap();
    desk.endpoint.sync_identity(&two.d).await.unwrap();
    assert!(!refuses(&two.phone, bob).await && !refuses(desk, bob).await);

    // The next one names that entry, though it came to nothing.
    let anew = reset_now(desk, &denies(dave)).await;
    submits(desk, &two.d, anew.clone()).await;
    submits(&two.phone, &two.p, anew.clone()).await;
    assert_eq!(two.agree().await.len(), 2);

    // Repeated with its signatures in another order, behind a change that took one rule back, it
    // brings nothing back.
    let lift = lifting(desk, dave).await;
    submits(desk, &two.d, lift.clone()).await;
    submits(&two.phone, &two.p, lift).await;
    let mut again = anew;
    again.signatures.reverse();
    journals(&two.broker, &again);
    assert!(two.agree().await.is_empty());
    two.close().await;
}

/// The opening that one statement carries.
fn opening(statement: &SignedControllerStatement) -> ConsentOpening {
    match &statement.statement.body {
        ControllerStatementBody::ConsentSealed(sealed) => sealed.opening().unwrap().clone(),
        _ => unreachable!(),
    }
}

/// What travels between the devices about openings, written down here on its own.
#[derive(serde::Serialize)]
enum Word {
    Opening(ConsentOpening),
}

/// An opening that fits no statement does nothing. One that fits a statement which would have been
/// refused in the open does nothing either, and holds up nothing that comes after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_opening_neither_sticks_nor_stands_in_the_way() {
    let two = Two::new(8_441).await;
    let desk = &two.desk;
    let [bob, carol] = [64, 65].map(person);
    let first = decided(desk, based(desk, &denies(bob)).await);
    // The same words, but with other random bytes: nobody signed that.
    let other = decided(desk, first.statement.body.opened().clone());
    // Three that the controllers did sign, about somebody else, from no version there ever was, and
    // about the past.
    let foreign = ConsentManifest {
        principal: bob,
        ..manifest(desk).await
    };
    let wrong_base = ConsentManifest {
        base_version: Some(77),
        version: 78,
        rules: Vec::new(),
        ..manifest(desk).await
    };
    let bad = [
        ControllerStatementBody::ConsentReplace(foreign),
        ControllerStatementBody::ConsentReplace(wrong_base),
        reset(desk, Some([9; 32]), &[]),
    ]
    .map(|body| decided(desk, body));
    let before = sorted(&two.phone).await;
    for statement in &bad {
        journals(&two.broker, statement);
    }

    let notes = two.note_to_self().await;
    let thread = desk.endpoint.space_info(notes).await.unwrap().main_thread;
    let mut said = Seq(0);
    for statement in bad.iter().chain([&other]) {
        let control = Payload::Control(ControlPayload::Domain {
            name: "rtk-sdk.consent-openings/1".into(),
            body: rtk_codec::to_vec(&Word::Opening(opening(statement))).unwrap(),
        });
        let sent = desk
            .endpoint
            .send(rtk_sdk::Compose::new(notes, thread, control));
        said = two
            .d
            .wait_accepted(sent.await.unwrap(), WAIT)
            .await
            .unwrap();
    }
    eventually(&two.phone.endpoint, || async {
        let info = two.phone.endpoint.space_info(notes).await;
        info.unwrap().cursor >= said
    })
    .await;
    two.phone.endpoint.sync_identity(&two.p).await.unwrap();
    assert_eq!(sorted(&two.phone).await, before);

    // Who hands their texts in hears that they came to nothing.
    for statement in &bad {
        let written = desk
            .endpoint
            .submit_controller_statement(&two.d, statement.clone());
        let refused = written.await.unwrap_err().outcome();
        assert!(
            matches!(refused, Outcome::PolicyDenied | Outcome::CasConflict),
            "{refused:?}"
        );
    }
    submits(desk, &two.d, first).await;
    comes_to_refuse(&two.phone, bob).await;
    let next = decided(&two.phone, based(&two.phone, &denies(carol)).await);
    submits(&two.phone, &two.p, next).await;
    comes_to_refuse(desk, carol).await;
    two.agree().await;
    two.close().await;
}

/// A device that is linked by hand and one that restores a backup know what the others know, without
/// any of them being online.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_and_a_handover_carry_what_was_decided() {
    let mut two = Two::new(8_451).await;
    let notes = two.note_to_self().await;
    let bob = person(66);
    submits(
        &two.desk,
        &two.d,
        decided(&two.desk, based(&two.desk, &denies(bob)).await),
    )
    .await;
    let rules = sorted(&two.desk).await;
    let recovery = || X25519Secret::generate(&mut SeededRng::from_u64(8_453));
    let plan = BackupPlan {
        space: notes,
        history: Vec::new(),
        recovery: Some(recovery().public_key()),
        expires: two.pki.now().saturating_add(DurationMs::from_days(20)),
    };
    let backup = two.desk.endpoint.create_backup(plan, None).await.unwrap();
    let by_hand = two.desk.link_device(&two.pki, 8_454).await;
    let restored = two.desk.link_device(&two.pki, 8_455).await;

    let journal = two.desk.endpoint.identity_notices().await.unwrap();
    let openings = two.desk.endpoint.consent_openings().await.unwrap();
    let taken = by_hand.endpoint.take_consent_openings(openings);
    taken.await.unwrap();
    by_hand
        .endpoint
        .take_identity_notices(journal)
        .await
        .unwrap();
    assert_eq!(sorted(&by_hand).await, rules);

    let r = online(&two.broker, &restored).await;
    restored.endpoint.sync_identity(&r).await.unwrap();
    assert!(!refuses(&restored, bob).await);
    let opened = restored.endpoint.open_backup(backup.envelope, recovery());
    let opened = opened.await.unwrap();
    restored.endpoint.restore_backup(opened).await.unwrap();
    assert_eq!(sorted(&restored).await, rules);
    r.close().await;
    two.close().await;
}

/// §12.9: a loosening needs its controllers. A statement that nobody signed, or that one key signed
/// and whose time to object is not over, changes nothing on any device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_loosening_needs_the_controllers_too() {
    let two = Two::new(8_471).await;
    let desk = &two.desk;
    let bob = person(69);
    blocks(desk, bob).await;
    let mut lift = lifting(desk, bob).await;
    let one = lift.signatures.remove(0);
    let submit = async |statement| {
        desk.endpoint
            .submit_controller_statement(&two.d, statement)
            .await
    };
    let written = submit(SignedControllerStatement {
        signatures: vec![one],
        ..lift.clone()
    });
    assert!(matches!(written.await, Ok(ControllerWrite::Pending(_))));
    assert!(refuses(desk, bob).await);
    lift.signatures.clear();
    assert_eq!(
        submit(lift.clone()).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    journals(&two.broker, &lift);
    desk.endpoint.sync_identity(&two.d).await.unwrap();
    assert!(refuses(desk, bob).await);
    two.close().await;
}

/// §4.6: a person lost every device and has no backup, and recovers with their code onto a new one,
/// whose keys take over after 72 hours. Nobody can read what they had decided. They start anew, and a
/// lost device that turns up with the old words follows them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_lost_every_device_starts_their_rules_anew() {
    lost_devices(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_from_before_the_block_cannot_reopen_contact_after_recovery() {
    lost_devices(true).await;
}

async fn lost_devices(restore: bool) {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(JournalPage::Kept);
    let mut old = Member::enroll(&pki, 8_481, PrincipalKind::Human).await;
    let principal = old.principal;
    let code = with_code(&mut old).await;
    let o = online(&broker, &old).await;
    let sender = Member::enroll(&pki, 8_484, PrincipalKind::Human).await;
    let (bob, carol) = (sender.principal, person(72));
    let wrap = || X25519Secret::generate(&mut SeededRng::from_u64(8_485));
    let backup = if restore {
        let space = old
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Solo),
                rtk_sdk::SpaceKind::Solo,
            )
            .await
            .unwrap();
        let plan = BackupPlan {
            space,
            history: Vec::new(),
            recovery: Some(wrap().public_key()),
            expires: pki.now().saturating_add(DurationMs::from_days(20)),
        };
        Some(
            old.endpoint
                .create_backup(plan, None)
                .await
                .unwrap()
                .envelope,
        )
    } else {
        None
    };
    submits(&old, &o, decided(&old, based(&old, &denies(bob)).await)).await;
    o.close().await;

    clock.advance(DurationMs::from_mins(1));
    let made = NewDevice::create(&pki, 8_482).await;
    let now = pki.now();
    let certificate = signed(
        DeviceCertificate {
            device: made.endpoint.device(),
            principal,
            device_key: made.endpoint.device_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::RecoverySigner(principal),
            issued_at: now,
        },
        &code,
    );
    let mut rng = SeededRng::from_u64(8_483);
    let next = RecoveryCode::generate(&mut rng);
    let rotation = RecoveryKeyRotation {
        role: None,
        controllers: None,
        backup_key: None,
        principal,
        old_key: Some(code.verifying_key()),
        new_key: next.verifying_key(),
        rotated_at: now,
    };
    let keys = [(); 2].map(|()| SigningKey::generate(&mut rng, KeyClass::Controller));
    let material = keys
        .iter()
        .map(|key| KeyMaterial::Ed25519(key.verifying_key()))
        .collect();
    let named = ControllerRecovery {
        principal,
        device: made.endpoint.device(),
        set: ControllerSet::new(1, material, 1, 2).unwrap(),
        at: now,
    };
    let host = rtk_identity::HostMark::default();
    let standing = made
        .endpoint
        .standing_for(principal, host, keys.to_vec())
        .await
        .unwrap();
    let controllers = RecoveredControllers {
        named: signed(named, &code),
        standing,
    };
    let admission = made
        .endpoint
        .prepare_recovery_admission(certificate, signed(rotation, &code), Some(controllers))
        .await
        .unwrap();
    let recovery = IdentityRecord::Recovery {
        announcement: admission.announcement.clone(),
        authority: None,
        certificate: Some(admission.certificate.clone()),
        controllers: admission.controllers,
        code: Some(SpentCode {
            signer: code.verifying_key(),
            rotation: admission.rotation,
            device_signature: admission.device_signature,
        }),
    };
    let recovery = IdentityEvent::Record(recovery).to_authority().unwrap();
    broker.keep_event(recovery).unwrap();
    let mut facts = old.facts.clone();
    facts.chain.push(ChainEntry {
        proof: rtk_identity::DeviceProof::Recovery(Box::new(admission.announcement)),
        certificate: admission.certificate.clone(),
        signer: code.verifying_key(),
    });
    facts
        .kt
        .push(pki.kt(admission.certificate.statement.clone()));
    let new = made
        .install(&pki, facts, admission.certificate, code.verifying_key())
        .await;
    clock.advance(DurationMs::from_hours(73));
    new.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    let n = online(&broker, &new).await;
    new.endpoint.sync_identity(&n).await.unwrap();
    if let Some(envelope) = backup {
        let saved = new.endpoint.open_backup(envelope, wrap()).await.unwrap();
        assert!(new.endpoint.restore_backup(saved).await.unwrap().consent);
        new.endpoint.sync_identity(&n).await.unwrap();
    }
    assert!(!refuses(&new, bob).await);
    // No opening or local copy of the block survived. Even after the
    // recovery window a direct introduction must not reach the airlock.
    sender.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    sender
        .endpoint
        .record_principal(old.facts.clone())
        .await
        .unwrap();
    new.endpoint
        .record_principal(sender.facts.clone())
        .await
        .unwrap();
    let space = sender
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Direct),
            rtk_sdk::SpaceKind::Direct { peer: principal },
        )
        .await
        .unwrap();
    let invitation = sender.endpoint.invite(space, principal).await.unwrap();
    let consider = async || {
        new.endpoint
            .consider_invitation(invitation.clone())
            .await
            .unwrap()
    };
    assert!(matches!(consider().await, rtk_sdk::JoinDecision::Declined));

    let by_new = |body: ControllerStatementBody| {
        let statement = ControllerStatement {
            principal,
            body: body.sealed(&mut rtk_crypto::OsRng).unwrap(),
            signed_at: pki.now(),
        };
        let signers: Vec<_> = keys.iter().collect();
        SignedControllerStatement::sign_ed25519(statement, &signers).unwrap()
    };
    let change = by_new(based(&new, &denies(carol)).await);
    let refused = new.endpoint.submit_controller_statement(&n, change).await;
    let Err(SdkError::Consent(ConsentRefused::Unread { follows })) = refused else {
        panic!("{refused:?}");
    };
    let anew = by_new(reset(&new, follows, &denies(carol)));
    submits(&new, &n, anew.clone()).await;
    assert!(refuses(&new, carol).await && !refuses(&new, bob).await);
    assert!(matches!(
        consider().await,
        rtk_sdk::JoinDecision::Held { .. }
    ));
    // It is not only once: what they decide from here on follows from it.
    let dave = person(73);
    let further = by_new(based(&new, &denies(dave)).await);
    submits(&new, &n, further.clone()).await;

    // The lost device turns up. What it knew is over on both.
    let openings = old.endpoint.consent_openings().await.unwrap();
    new.endpoint.take_consent_openings(openings).await.unwrap();
    old.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    let o = online(&broker, &old).await;
    old.endpoint.sync_identity(&o).await.unwrap();
    submits(&old, &o, anew).await;
    submits(&old, &o, further).await;
    new.endpoint.sync_identity(&n).await.unwrap();
    let rules = sorted(&new).await;
    assert_eq!(rules, sorted(&old).await);
    assert!(refuses(&new, dave).await && !refuses(&new, bob).await);
    n.close().await;
    o.close().await;
}

/// The controllers lift a block and later refuse the same person again, by a start anew or
/// by a plain replacement. A device that was away follows the last word.
async fn a_later_refusal_stands(seed: u64, anew: bool) {
    let mut two = Two::new(seed).await;
    let notes = two.note_to_self().await;
    let bob = person(91);
    blocks(&two.desk, bob).await;
    comes_to_refuse(&two.phone, bob).await;
    two.p.close().await;
    let lift = lifting(&two.desk, bob).await;
    submits(&two.desk, &two.d, lift.clone()).await;
    assert!(!refuses(&two.desk, bob).await);
    assert_eq!(
        manifest(&two.desk).await.version,
        lift.statement.body.next_manifest().unwrap().version,
        "a lift and its signed replacement are one version"
    );
    let again = if anew {
        reset_now(&two.desk, &denies(bob)).await
    } else {
        decided(&two.desk, based(&two.desk, &denies(bob)).await)
    };
    submits(&two.desk, &two.d, again.clone()).await;
    assert!(refuses(&two.desk, bob).await);

    // The phone reads the journal before it hears the words of the desk.
    let journal = two.desk.endpoint.identity_notices().await.unwrap();
    let phone = &two.phone.endpoint;
    phone.take_identity_notices(journal).await.unwrap();
    let known = if anew {
        vec![opening(&again)]
    } else {
        vec![opening(&lift), opening(&again)]
    };
    phone.take_consent_openings(known).await.unwrap();
    assert!(refuses(&two.phone, bob).await, "before the word on blocks");
    // A later message on the same sender chain is a delivery barrier for the lift.
    let thread = two
        .desk
        .endpoint
        .space_info(notes)
        .await
        .unwrap()
        .main_thread;
    let marker = two
        .desk
        .endpoint
        .send_text(notes, thread, "after lift".into())
        .await
        .unwrap();
    let through = two.d.wait_accepted(marker, WAIT).await.unwrap();
    two.p = online(&two.broker, &two.phone).await;
    eventually(phone, || async {
        phone.space_info(notes).await.unwrap().cursor >= through
    })
    .await;
    two.phone.endpoint.sync_identity(&two.p).await.unwrap();
    two.desk.endpoint.sync_identity(&two.d).await.unwrap();
    assert!(refuses(&two.desk, bob).await, "desk");
    assert!(refuses(&two.phone, bob).await, "phone lost the refusal");
    two.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_in_a_start_anew_outlasts_an_earlier_lift() {
    a_later_refusal_stands(8_801, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_in_a_replacement_outlasts_an_earlier_lift() {
    a_later_refusal_stands(8_811, false).await;
}

/// A loosening that a device vetoed does not come back when a server repeats it with an
/// entry added to its signatures.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vetoed_loosening_does_not_return_repeated() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(JournalPage::Kept);
    let desk = Member::enroll(&pki, 8_821, PrincipalKind::Human).await;
    let d = online(&broker, &desk).await;
    let opt_in = ControllerStatementBody::BridgeOptIn {
        target: BridgeTarget::Attachment(RegistrationId::from_bytes([93; 16])),
        space: None,
        expiry: pki.now().saturating_add(DurationMs::from_days(20)),
    };
    let bridged = async || {
        let held = desk.endpoint.consent_manifest(desk.principal).await;
        let held = held.unwrap();
        held.is_some_and(|held| {
            held.statement
                .rules
                .iter()
                .any(|rule| rule.bridge().is_some())
        })
    };
    let mut lift = decided(&desk, opt_in);
    lift.signatures.truncate(1);
    let written = desk.endpoint.submit_controller_statement(&d, lift.clone());
    let Ok(ControllerWrite::Pending(change)) = written.await else {
        panic!("not pending");
    };
    let proposal = rtk_sdk::proposal_id(&change.digest);
    desk.endpoint.veto_as_device(&d, proposal).await.unwrap();
    // The key that signed it is held up until its time to object is over; a server can wait.
    clock.advance(DurationMs::from_hours(73));
    desk.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    let state = desk.endpoint.sync_identity(&d).await.unwrap();
    assert!(state.pending().next().is_none());
    let mut again = lift.clone();
    let key = SigningKey::generate(&mut SeededRng::from_u64(8_822), KeyClass::Controller);
    let junk = SignedControllerStatement::sign_ed25519(lift.statement.clone(), &[&key]).unwrap();
    again.signatures.extend(junk.signatures);
    journals(&broker, &again);
    desk.endpoint.sync_identity(&d).await.unwrap();
    assert!(!bridged().await);
    clock.advance(DurationMs::from_hours(73));
    desk.endpoint.apply_feeds(pki.feeds(3)).await.unwrap();
    d.close().await;
    let d = online(&broker, &desk).await;
    desk.endpoint.sync_identity(&d).await.unwrap();
    assert!(!bridged().await, "the vetoed loosening took effect");
    d.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_copy_cannot_preempt_a_valid_signed_manifest() {
    let two = Two::new(8_831).await;
    let bob = person(94);
    let signed = decided(&two.desk, based(&two.desk, &denies(bob)).await);
    let mut damaged = signed.clone();
    damaged.signatures.clear();
    journals(&two.broker, &damaged);
    journals(&two.broker, &signed);
    two.desk.endpoint.sync_identity(&two.d).await.unwrap();
    two.desk
        .endpoint
        .take_consent_openings(vec![opening(&signed)])
        .await
        .unwrap();
    assert!(refuses(&two.desk, bob).await);
    two.close().await;
}

/// A complete read is dated by the sequencer. A fast device cannot skip
/// the end of the veto window, and a slow one can use its signed completion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_waits_for_the_brokers_window_on_both_sides_of_clock_skew() {
    for ahead in [true, false] {
        let start = SystemClock.now();
        let broker_time = Arc::new(ManualClock::new(start));
        let device_time = Arc::new(ManualClock::new(start));
        let mut pki = Pki::new(broker_time.clone());
        let broker = pki.sqlite_broker();
        pki.clock = device_time.clone();
        broker.serve_journal_pages(JournalPage::Kept);
        let desk = Member::enroll(&pki, 8_841, PrincipalKind::Human).await;
        let client = online(&broker, &desk).await;
        let bob = person(95);
        let mut reset = reset_now(&desk, &denies(bob)).await;
        reset.signatures.truncate(1);
        let written = desk
            .endpoint
            .submit_controller_statement(&client, reset)
            .await
            .unwrap();
        assert!(matches!(written, ControllerWrite::Pending(_)));
        client.close().await;
        let before = DurationMs::from_secs(72 * 3600 - 10);
        let after = DurationMs::from_secs(72 * 3600 + 10);
        broker_time.advance(if ahead { before } else { after });
        device_time.advance(if ahead { after } else { before });
        desk.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
        let client = online(&broker, &desk).await;
        desk.endpoint.sync_identity(&client).await.unwrap();
        assert_eq!(refuses(&desk, bob).await, !ahead);
        if ahead {
            broker_time.advance(DurationMs::from_secs(20));
            desk.endpoint.sync_identity(&client).await.unwrap();
            assert!(refuses(&desk, bob).await);
        }
        client.close().await;
    }
}

#[tokio::test]
async fn an_agents_first_local_manifest_cannot_opt_in_to_a_bridge() {
    let pki = Pki::new(Arc::new(SystemClock));
    let agent = Member::enroll_undecided(
        &pki,
        8_851,
        PrincipalKind::Agent,
        pki.feeds(1),
        KeyCustody::PrincipalHeld,
        false,
    )
    .await;
    let rule = ConsentRule::new(
        rtk_proto::ConsentSubject::ViaBridge,
        rtk_proto::ConsentAction::Derivatives,
        rtk_proto::ConsentDecision::Allow,
        None,
        rtk_proto::ConsentScope::Global,
        Some(pki.now().saturating_add(DurationMs::from_days(7))),
        false,
        Some(BridgeTarget::Attachment(RegistrationId::from_bytes(
            [95; 16],
        ))),
        None,
    )
    .unwrap();
    let first = ConsentManifest {
        principal: agent.principal,
        version: 1,
        base_version: None,
        rules: vec![rule],
        issued_at: pki.now(),
    };
    let error = agent
        .endpoint
        .configure_consent(Some(first), None)
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::SeparationRequired);
    assert!(
        agent
            .endpoint
            .consent_manifest(agent.principal)
            .await
            .unwrap()
            .is_none()
    );
}

/// A broadcast receipt proves one position, never the absence of a later objection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delayed_veto_cannot_lose_to_the_other_devices_clock() {
    for veto in [true, false] {
        let clock = Arc::new(ManualClock::new(SystemClock.now()));
        let pki = Pki::new(clock.clone());
        let broker = pki.sqlite_broker();
        broker.serve_journal_pages(JournalPage::Kept);
        let mut desk = Member::enroll(&pki, 8861, PrincipalKind::Human).await;
        let phone = desk.link_device(&pki, 8862).await;
        introduce(&desk, &phone).await;
        let d = online(&broker, &desk).await;
        let key = SigningKey::generate(&mut SeededRng::from_u64(8863), KeyClass::Controller);
        let mut change = decided(
            &desk,
            ControllerStatementBody::ControllerChange {
                base_version: 1,
                proposed_at: pki.now(),
                change: rtk_proto::ControllerSetChange::AddKey(KeyMaterial::Ed25519(
                    key.verifying_key(),
                )),
            },
        );
        change.signatures.truncate(1);
        let ControllerWrite::Pending(open) = desk
            .endpoint
            .submit_controller_statement(&d, change)
            .await
            .unwrap()
        else {
            panic!("one-key change waits")
        };
        let notices = desk.endpoint.identity_notices().await.unwrap();
        phone.endpoint.take_identity_notices(notices).await.unwrap();
        if veto {
            desk.endpoint
                .veto_as_device(&d, rtk_sdk::proposal_id(&open.digest))
                .await
                .unwrap();
        }
        clock.advance(DurationMs::from_hours(73));
        for member in [&desk, &phone] {
            member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
        }
        assert_eq!(phone.endpoint.controller_set().await.unwrap().version(), 1);
        let p = online(&broker, &phone).await;
        for (member, client) in [(&phone, &p), (&desk, &d)] {
            member.endpoint.sync_identity(client).await.unwrap();
            assert_eq!(
                member.endpoint.controller_set().await.unwrap().version(),
                if veto { 1 } else { 2 }
            );
        }
        p.close().await;
        d.close().await;
    }
}
