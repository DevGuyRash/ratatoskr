mod common;
use common::*;
use proptest::prelude::*;
use rtk_secrets::{epoch::*, ledger::*, release::*, *};
use rtk_types::*;
use std::collections::{BTreeMap, BTreeSet};
fn channel() -> Channel {
    Channel {
        class: ObservationClass::C1Declassified,
        symbols: 4,
        buckets: 2,
        first_at: Timestamp::from_millis(100),
        bucket_width: DurationMs::from_millis(10),
    }
}
fn sources() -> BTreeMap<LineageId, ChargeSource> {
    BTreeMap::from([(
        LineageId::from_bytes([1; 16]),
        ChargeSource {
            slice: SliceId([1; 16]),
            custodian: CustodianId([1; 32]),
        },
    )])
}
fn commit(
    book: &mut ReleaseBook,
    ledgers: &mut BTreeMap<LineageId, LeakageLedger>,
    v: &mut VerifierState,
    id: u8,
    symbol: u64,
    bucket: u64,
) {
    let release = ReleaseId([id; 16]);
    let command = book.commit_command(release, symbol, bucket).unwrap();
    let proof = QuorumEvidence {
        epoch: v.epoch(),
        command,
        signers: BTreeSet::from([principal(1)]),
    };
    let authorization = v
        .authorize(
            AuthorizationId([id; 16]),
            command,
            Some(release),
            Some(&proof),
        )
        .unwrap();
    book.commit(
        release,
        1,
        symbol,
        bucket,
        ledgers,
        v,
        &authorization,
        Some(&proof),
    )
    .unwrap();
}
#[test]
fn durable_barrier_exact_bytes_fencing_and_multi_lineage_provenance() {
    let l = ledger();
    let mut ledgers = BTreeMap::from([(l.id(), l)]);
    let mut sources = sources();
    let mut second = LeakageLedger::new(LineageId::from_bytes([2; 16]), 128, 80, None).unwrap();
    second
        .allocate(SliceId([2; 16]), CustodianId([1; 32]), 48)
        .unwrap();
    sources.insert(
        second.id(),
        ChargeSource {
            slice: SliceId([2; 16]),
            custodian: CustodianId([1; 32]),
        },
    );
    ledgers.insert(second.id(), second);
    let mut b = ReleaseBook::default();
    let cell = CellId([1; 16]);
    b.create_cell(cell, Charge::bits(3).unwrap(), 1).unwrap();
    for id in ledgers.keys() {
        b.deliver(
            cell,
            1,
            *id,
            Provenance::UncertifiedMediated,
            &ledgers,
            &sources,
        )
        .unwrap();
    }
    assert_eq!(b.lineages(cell).unwrap().len(), 2);
    let release = ReleaseId([1; 16]);
    assert_eq!(
        b.reserve(
            cell,
            1,
            release,
            channel(),
            &BTreeSet::new(),
            &sources,
            &mut ledgers
        )
        .unwrap(),
        Admission::Compute
    );
    let saved = rtk_codec::to_vec(&b).unwrap();
    let mut recovered: ReleaseBook = rtk_codec::from_slice(&saved).unwrap();
    assert_eq!(
        recovered
            .deliver(
                cell,
                1,
                LineageId::from_bytes([1; 16]),
                Provenance::Veiled,
                &ledgers,
                &sources
            )
            .unwrap(),
        Delivery::Queued
    );
    assert!(
        recovered
            .emit(release, 1, Timestamp::from_millis(100))
            .is_err()
    );
    let mut v = VerifierState::new(set()).unwrap();
    commit(&mut recovered, &mut ledgers, &mut v, 1, 3, 1);
    for l in ledgers.values() {
        assert_eq!(l.spent_bits(), 3.0);
    }
    let bytes = recovered
        .emit(release, 1, Timestamp::from_millis(110))
        .unwrap();
    assert_eq!(bytes, recovered.stored(release).unwrap());
    assert_eq!(channel().decode(&bytes).unwrap(), (3, 1));
    assert_eq!(
        recovered
            .emit(release, 1, Timestamp::from_millis(110))
            .unwrap(),
        bytes
    );
    assert!(
        recovered
            .emit(release, 1, Timestamp::from_millis(111))
            .is_err()
    );
    recovered.takeover(cell, 1, 2, true).unwrap();
    assert_eq!(
        recovered
            .emit(release, 1, Timestamp::from_millis(110))
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    recovered.destroy(cell, 2).unwrap();
    assert!(
        recovered
            .create_cell(cell, Charge::bits(1).unwrap(), 3)
            .is_err()
    );
}
#[test]
fn capacity_refusal_is_sealed_before_computation_and_certified_outputs_do_not_taint() {
    let mut l = ledger();
    l.lower_cap(2).unwrap();
    let mut ledgers = BTreeMap::from([(l.id(), l)]);
    let mut b = ReleaseBook::default();
    let cell = CellId([1; 16]);
    b.create_cell(cell, Charge::bits(3).unwrap(), 1).unwrap();
    let id = LineageId::from_bytes([1; 16]);
    for p in [
        Provenance::KeyBound,
        Provenance::TwinMatched,
        Provenance::ValidatedIdentifier,
        Provenance::ChargedProjection,
    ] {
        assert_eq!(
            b.deliver(cell, 1, id, p, &ledgers, &sources()).unwrap(),
            Delivery::Certified
        );
    }
    assert!(b.lineages(cell).unwrap().is_empty());
    assert_eq!(
        b.deliver(
            cell,
            1,
            id,
            Provenance::UncertifiedMediated,
            &ledgers,
            &sources()
        )
        .unwrap_err()
        .outcome(),
        Outcome::CellWouldSeal
    );
    assert_eq!(
        b.reserve(
            cell,
            1,
            ReleaseId([1; 16]),
            channel(),
            &BTreeSet::from([id]),
            &sources(),
            &mut ledgers
        )
        .unwrap(),
        Admission::Sealed
    );
    assert_eq!(ledgers[&id].reserved_factor(), 1);
    let mut v = VerifierState::new(set()).unwrap();
    commit(&mut b, &mut ledgers, &mut v, 1, 0, 0);
    assert_eq!(
        channel()
            .decode(
                &b.emit(ReleaseId([1; 16]), 1, Timestamp::from_millis(100))
                    .unwrap()
            )
            .unwrap(),
        (0, 0)
    );
}
#[test]
fn a_cell_pays_for_what_it_supplies_once_it_holds_an_uncertified_projection() {
    let id = LineageId::from_bytes([1; 16]);
    let mut ledgers = BTreeMap::from([(id, ledger())]);
    let mut b = ReleaseBook::default();
    let cell = CellId([1; 16]);
    b.create_cell(cell, Charge::bits(0).unwrap(), 1).unwrap();
    let supply = |b: &ReleaseBook, ledgers: &mut BTreeMap<_, _>, n: u8, alphabet| {
        b.supply(cell, 1, ReleaseId([n; 16]), alphabet, &sources(), ledgers)
    };
    let deliver = |b: &mut ReleaseBook, ledgers: &BTreeMap<_, _>, provenance| {
        b.deliver(cell, 1, id, provenance, ledgers, &sources())
            .unwrap()
    };
    supply(&b, &mut ledgers, 1, None).unwrap();
    deliver(&mut b, &ledgers, Provenance::Contained);
    supply(&b, &mut ledgers, 2, None).unwrap();
    assert_eq!(ledgers[&id].spent_bits(), 0.0);

    deliver(&mut b, &ledgers, Provenance::UncertifiedMediated);
    supply(&b, &mut ledgers, 3, Some(Charge::bits(5).unwrap())).unwrap();
    assert_eq!(ledgers[&id].spent_bits(), 5.0);
    // One value to choose from says nothing, and free text says more than any budget covers.
    supply(&b, &mut ledgers, 4, Some(Charge::bits(0).unwrap())).unwrap();
    assert_eq!(
        supply(&b, &mut ledgers, 5, None).unwrap_err().outcome(),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(ledgers[&id].spent_bits(), 5.0);
}
proptest! {
 #[test]
 fn ci5_parser_never_accepts_extra_channels(bytes in prop::collection::vec(any::<u8>(),0..40)) {let c=channel();if let Ok((s,t))=c.decode(&bytes){prop_assert!(s<4 && t<2);prop_assert_eq!(c.encode(s,t).unwrap().to_vec(),bytes);}}
 #[test]
 fn chain_rule_exact_products(alphabets in prop::collection::vec(2u64..9,1..30)) {let mut l=ledger();let mut total=1u64;for (i,a) in alphabets.into_iter().enumerate(){let id=ReleaseId((i as u128).to_be_bytes());let result=l.reserve(id,SliceId([1;16]),CustodianId([1;32]),Charge::alphabet(a,1).unwrap());if let Some(next)=total.checked_mul(a).filter(|n|*n<=1u64<<48){prop_assert!(result.is_ok());l.consume(id).unwrap();total=next;prop_assert_eq!(l.spent_factor(),total);}else{prop_assert!(result.is_err());}prop_assert!(l.spent_factor()<=1u64<<48);}}
}

#[test]
fn aborted_slot_emits_sealed_then_later_slots_continue() {
    let l = ledger();
    let mut ledgers = BTreeMap::from([(l.id(), l)]);
    let mut b = ReleaseBook::default();
    let cell = CellId([9; 16]);
    b.create_cell(cell, Charge::bits(1).unwrap(), 1).unwrap();
    let extra = BTreeSet::from([LineageId::from_bytes([1; 16])]);
    let c = channel();
    b.reserve(
        cell,
        1,
        ReleaseId([1; 16]),
        c.clone(),
        &extra,
        &sources(),
        &mut ledgers,
    )
    .unwrap();
    b.abort_unobserved(ReleaseId([1; 16]), 1, &mut ledgers)
        .unwrap();
    let mut later = c;
    later.first_at = Timestamp::from_millis(120);
    b.reserve(
        cell,
        1,
        ReleaseId([2; 16]),
        later,
        &extra,
        &sources(),
        &mut ledgers,
    )
    .unwrap();
    let mut v = VerifierState::new(set()).unwrap();
    commit(&mut b, &mut ledgers, &mut v, 1, 0, 0);
    assert_eq!(
        b.deliver(
            cell,
            1,
            LineageId::from_bytes([1; 16]),
            Provenance::Veiled,
            &ledgers,
            &sources()
        )
        .unwrap(),
        Delivery::Queued
    );
    b.emit(ReleaseId([1; 16]), 1, Timestamp::from_millis(100))
        .unwrap();
    commit(&mut b, &mut ledgers, &mut v, 2, 2, 0);
    b.emit(ReleaseId([2; 16]), 1, Timestamp::from_millis(120))
        .unwrap();
    assert_eq!(ledgers[&LineageId::from_bytes([1; 16])].spent_bits(), 3.0);
}

#[test]
fn new_release_book_cannot_adopt_an_existing_debit() {
    for consumed in [false, true] {
        let mut l = ledger();
        let id = l.id();
        let release = ReleaseId([8; 16]);
        l.reserve(
            release,
            SliceId([1; 16]),
            CustodianId([1; 32]),
            channel().charge().unwrap(),
        )
        .unwrap();
        if consumed {
            l.consume(release).unwrap();
        }
        let before = rtk_codec::to_vec(&l).unwrap();
        let mut ledgers = BTreeMap::from([(id, l)]);
        let mut book = ReleaseBook::default();
        let cell = CellId([8; 16]);
        book.create_cell(cell, Charge::bits(3).unwrap(), 1).unwrap();
        assert!(
            book.reserve(
                cell,
                1,
                release,
                channel(),
                &BTreeSet::from([id]),
                &sources(),
                &mut ledgers
            )
            .is_err()
        );
        assert_eq!(rtk_codec::to_vec(&ledgers[&id]).unwrap(), before);
        assert!(book.commit_command(release, 2, 0).is_err());
        assert_eq!(
            book.reserve(
                cell,
                1,
                ReleaseId([9; 16]),
                channel(),
                &BTreeSet::from([id]),
                &sources(),
                &mut ledgers
            )
            .unwrap(),
            Admission::Compute
        );
    }
}

#[test]
fn delivery_preserves_pause_refusal_instead_of_claiming_capacity_exhaustion() {
    let mut l = ledger();
    l.register_non_independent(100).unwrap();
    let id = l.id();
    let ledgers = BTreeMap::from([(id, l)]);
    let mut b = ReleaseBook::default();
    let cell = CellId([1; 16]);
    b.create_cell(cell, Charge::bits(1).unwrap(), 1).unwrap();
    assert_eq!(
        b.deliver(
            cell,
            1,
            id,
            Provenance::UncertifiedMediated,
            &ledgers,
            &sources()
        )
        .unwrap_err()
        .outcome(),
        Outcome::BoundViolated {
            parameter: Param::QL
        }
    );
    assert!(b.lineages(cell).unwrap().is_empty());
}
