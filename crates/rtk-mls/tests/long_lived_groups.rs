//! A group outlives the KeyPackages its members joined with (PRD §4.3, RFC 9420 §7.3): members
//! that never committed keep the leaf they joined with, and a member that was away reads the
//! commits of that time when it comes back. These groups live in the past by the system's clock and
//! are used now.
mod common;
use common::*;
use rtk_mls::{Group, GroupPolicy, KEY_PACKAGE_LIFETIME, KeyPackage, Provider, Validation};
use rtk_types::{DurationMs, Timestamp};

fn ago(now: Timestamp, by: DurationMs) -> Timestamp {
    Timestamp::from_millis(now.as_millis() - by.as_millis())
}

#[test]
fn a_newcomer_joins_a_group_with_a_member_whose_key_package_has_lapsed_since() {
    let mut w = World::new();
    let last = DurationMs::from_secs(10);
    let lapses = std::time::Instant::now() + std::time::Duration::from_secs(12);
    let now = w.now;
    // Bob joins in the last seconds of his KeyPackage and never commits.
    w.now = ago(now, KEY_PACKAGE_LIFETIME.saturating_sub(last));
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let mut carol = w.device(3);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    w.now = now;
    std::thread::sleep(lapses.saturating_duration_since(std::time::Instant::now()));
    invite(&w, group, &mut alice, &mut carol);
    assert_eq!(carol.info(&w, group).members.len(), 3);
    let (header, message) = carol.encrypt(&w, group, b"hello");
    assert_eq!(
        *alice.decrypt(&w, group, &header, &message).plaintext,
        b"hello"[..]
    );
}

#[test]
fn a_member_that_was_away_for_months_follows_the_commits_it_missed() {
    let mut w = World::new();
    let now = w.now;
    w.now = ago(
        now,
        KEY_PACKAGE_LIFETIME.saturating_add(DurationMs::from_days(30)),
    );
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let mut carol = w.device(3);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let (commit, header, consent) = invite(&w, group, &mut alice, &mut carol);
    // Bob was off. The commit is checked at the time it was sequenced, and read when the
    // KeyPackage it adds has long lapsed.
    let summary = bob.process_commit(&w, group, &commit, &header, &[consent]);
    assert_eq!(summary.adds.len(), 1);
    w.now = now;
    let (header, message) = alice.encrypt(&w, group, b"welcome back");
    assert_eq!(
        *bob.decrypt(&w, group, &header, &message).plaintext,
        b"welcome back"[..]
    );
}

#[test]
fn a_key_package_that_had_lapsed_when_it_was_added_is_refused_however_late_it_is_read() {
    let mut w = World::new();
    let now = w.now;
    let made = ago(
        now,
        KEY_PACKAGE_LIFETIME.saturating_add(DurationMs::from_days(30)),
    );
    w.now = made;
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let mut carol = w.device(3);
    let group = alice.create(&w, space(), GroupPolicy::default());
    invite(&w, group, &mut alice, &mut bob);
    let package = carol.key_package(&w);
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    // Alice pretends that it is still the day the KeyPackage was made.
    let commit = group
        .add_against_the_lock(&p, &alice.signer, &header, &package, &w.validation())
        .unwrap();
    drop(tx);
    for (sequenced, follows) in [
        (made.saturating_add(KEY_PACKAGE_LIFETIME), false),
        (now, false),
        (made, true),
    ] {
        let tx = bob.store.transaction();
        let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
        let v = Validation {
            now: sequenced,
            ..w.validation()
        };
        let read = group.process(&p, &commit, &header, &v);
        assert_eq!(read.is_ok(), follows);
    }
}

#[test]
fn an_erased_key_package_opens_no_welcome() {
    let w = World::new();
    let mut alice = w.device(1);
    let mut bob = w.device(2);
    let group = alice.create(&w, space(), GroupPolicy::default());
    let kp = bob.key_package(&w);
    let consent = bob.consent(&w, &kp, space(), alice.certificate.principal);
    let header = alice.header(space());
    let tx = alice.store.transaction();
    let p = Provider::new(&w.crypto, &mut alice.rng, &tx);
    let messages = group
        .add_member(
            &p,
            &alice.signer,
            &header,
            &consent,
            &w.validation(),
            |_| Ok(()),
        )
        .unwrap();
    drop(tx);
    let tx = bob.store.transaction();
    let p = Provider::new(&w.crypto, &mut bob.rng, &tx);
    KeyPackage::erase(&p, kp.reference()).unwrap();
    let policy = GroupPolicy::default();
    let joined = Group::join(
        &p,
        &messages.welcome,
        &consent,
        &policy,
        &w.validation(),
        |_| Ok(()),
    );
    assert!(joined.is_err());
}
