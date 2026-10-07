//! The journal envelope and its hash chain (§19).

mod common;

use common::*;
use rtk_proto::*;
use rtk_types::Generation;

fn chain(len: usize) -> Vec<JournalEntry> {
    let keys = keys();
    let events = authority_events(&keys);
    let mut head = JournalHead::genesis(Scope::Space(space()));
    let mut entries = Vec::new();
    for (_, event) in events.iter().cycle().take(len) {
        let entry = JournalEntry::after(
            &head,
            Generation(1),
            event.dedup_key().unwrap(),
            event.to_body().unwrap(),
        )
        .unwrap();
        head = entry.head();
        entries.push(entry);
    }
    entries
}

#[test]
fn an_unbroken_chain_verifies_to_its_head() {
    let entries = chain(20);
    let genesis = JournalHead::genesis(Scope::Space(space()));
    let head = verify_chain(&genesis, &entries).unwrap();
    assert_eq!(head, entries.last().unwrap().head());
    assert_eq!(head.position, 20);
    // Verification can resume from any head inside the chain.
    assert_eq!(
        verify_chain(&entries[9].head(), &entries[10..]).unwrap(),
        head
    );
    // Every entry round-trips with its hash.
    for entry in &entries {
        let bytes = rtk_codec::to_vec(entry).unwrap();
        assert_eq!(
            &rtk_codec::from_slice::<JournalEntry>(&bytes).unwrap(),
            entry
        );
    }
}

#[test]
fn a_gap_a_wrong_link_another_scope_or_an_older_generation_breaks_the_chain() {
    let entries = chain(5);
    let genesis = JournalHead::genesis(Scope::Space(space()));

    let mut gap = entries.clone();
    gap.remove(2);
    assert_eq!(
        verify_chain(&genesis, &gap),
        Err(ProtoError::ChainBroken(4))
    );

    let forked = JournalEntry::new(
        Scope::Space(space()),
        3,
        Generation(1),
        EntryHash([9; 32]),
        entries[2].dedup_key(),
        entries[2].body().to_vec(),
    )
    .unwrap();
    let mut wrong_link = entries.clone();
    wrong_link[2] = forked;
    assert_eq!(
        verify_chain(&genesis, &wrong_link),
        Err(ProtoError::ChainBroken(3))
    );

    let other_scope = JournalHead::genesis(Scope::Principal(principal()));
    assert_eq!(
        verify_chain(&other_scope, &entries),
        Err(ProtoError::ChainBroken(1))
    );

    let deposed = JournalEntry::after(
        &entries[1].head(),
        Generation(0),
        entries[2].dedup_key(),
        entries[2].body().to_vec(),
    )
    .unwrap();
    let mut stale = entries[..2].to_vec();
    stale.push(deposed);
    assert_eq!(
        verify_chain(&genesis, &stale),
        Err(ProtoError::ChainBroken(3))
    );

    // Succession raises the generation; the chain continues.
    let succeeded = JournalEntry::after(
        &entries[4].head(),
        Generation(2),
        entries[0].dedup_key(),
        entries[0].body().to_vec(),
    )
    .unwrap();
    let mut longer = entries.clone();
    longer.push(succeeded);
    assert!(verify_chain(&genesis, &longer).is_ok());
}

#[test]
fn a_tampered_entry_does_not_decode() {
    let entries = chain(1);
    let mut bytes = rtk_codec::to_vec(&entries[0]).unwrap();
    // Flip a byte inside the body (the body is the largest field, ending before the trailing
    // fields; any change to a hashed field breaks the stored hash).
    let body = entries[0].body();
    let at = bytes.windows(body.len()).position(|w| w == body).unwrap();
    bytes[at + body.len() / 2] ^= 0x01;
    assert!(rtk_codec::from_slice::<JournalEntry>(&bytes).is_err());
}

#[test]
fn positions_start_at_one() {
    let entries = chain(1);
    assert_eq!(entries[0].position(), 1);
    assert_eq!(entries[0].prev_hash(), EntryHash::GENESIS);
    assert!(
        JournalEntry::new(
            Scope::Deployment,
            0,
            Generation(0),
            EntryHash::GENESIS,
            DedupKey([0; 32]),
            Vec::new()
        )
        .is_err()
    );
}
