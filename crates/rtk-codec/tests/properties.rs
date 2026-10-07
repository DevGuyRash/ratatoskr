//! Property tests: round-trip, canonicality, and no panic on hostile input.

use std::collections::{BTreeMap, HashMap};

use proptest::collection::{btree_map, hash_map, vec};
use proptest::prelude::*;
use rtk_codec::{from_slice, to_vec};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Id([u8; 16]);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum Item {
    Unit,
    Newtype(u64),
    Tuple(i32, String),
    Record { x: Option<bool>, y: Vec<u16> },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Sample {
    flag: bool,
    small: u8,
    tiny: i8,
    mid: u16,
    short: i16,
    word: u32,
    int: i32,
    wide: u64,
    long: i64,
    huge: u128,
    signed_huge: i128,
    real: f64,
    single: f32,
    letter: char,
    text: String,
    #[serde(with = "serde_bytes")]
    blob: Vec<u8>,
    raw: Vec<u8>,
    fixed: [u8; 8],
    id: Id,
    maybe: Option<u32>,
    pair: (u8, i64),
    unit: (),
    items: Vec<Item>,
    by_name: BTreeMap<String, Item>,
    by_number: BTreeMap<u64, bool>,
}

fn item() -> impl Strategy<Value = Item> {
    prop_oneof![
        Just(Item::Unit),
        any::<u64>().prop_map(Item::Newtype),
        (any::<i32>(), ".{0,12}").prop_map(|(a, b)| Item::Tuple(a, b)),
        (any::<Option<bool>>(), vec(any::<u16>(), 0..6)).prop_map(|(x, y)| Item::Record { x, y }),
    ]
}

fn finite_f64() -> impl Strategy<Value = f64> {
    any::<f64>().prop_filter("NaN is not encodable", |f| !f.is_nan())
}

fn finite_f32() -> impl Strategy<Value = f32> {
    any::<f32>().prop_filter("NaN is not encodable", |f| !f.is_nan())
}

prop_compose! {
    fn integers()(
        small in any::<u8>(),
        tiny in any::<i8>(),
        mid in any::<u16>(),
        short in any::<i16>(),
        word in any::<u32>(),
        int in any::<i32>(),
        wide in any::<u64>(),
        long in any::<i64>(),
        huge in any::<u128>(),
        signed_huge in any::<i128>(),
    ) -> (u8, i8, u16, i16, u32, i32, u64, i64, u128, i128) {
        (small, tiny, mid, short, word, int, wide, long, huge, signed_huge)
    }
}

prop_compose! {
    fn sample()(
        ints in integers(),
        flag in any::<bool>(),
        real in finite_f64(),
        single in finite_f32(),
        letter in any::<char>(),
        text in ".{0,24}",
        blob in vec(any::<u8>(), 0..40),
        raw in vec(any::<u8>(), 0..40),
        fixed in any::<[u8; 8]>(),
        id in any::<[u8; 16]>(),
        maybe in any::<Option<u32>>(),
        pair in any::<(u8, i64)>(),
        items in vec(item(), 0..5),
        by_name in btree_map(".{0,8}", item(), 0..5),
        by_number in btree_map(any::<u64>(), any::<bool>(), 0..5),
    ) -> Sample {
        let (small, tiny, mid, short, word, int, wide, long, huge, signed_huge) = ints;
        Sample {
            flag, small, tiny, mid, short, word, int, wide, long, huge, signed_huge, real, single,
            letter, text, blob, raw, fixed, id: Id(id), maybe, pair, unit: (), items, by_name,
            by_number,
        }
    }
}

/// One edit to an encoding: overwrite, insert, or delete a byte, or truncate.
#[derive(Debug, Clone)]
enum Mutation {
    Set(usize, u8),
    Insert(usize, u8),
    Delete(usize),
    Truncate(usize),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<usize>(), any::<u8>()).prop_map(|(i, b)| Mutation::Set(i, b)),
        (any::<usize>(), any::<u8>()).prop_map(|(i, b)| Mutation::Insert(i, b)),
        any::<usize>().prop_map(Mutation::Delete),
        any::<usize>().prop_map(Mutation::Truncate),
    ]
}

fn apply(bytes: &mut Vec<u8>, mutation: &Mutation) {
    let len = bytes.len();
    match *mutation {
        Mutation::Set(i, b) if len > 0 => bytes[i % len] = b,
        Mutation::Insert(i, b) => bytes.insert(i % (len + 1), b),
        Mutation::Delete(i) if len > 0 => {
            bytes.remove(i % len);
        }
        Mutation::Truncate(i) => bytes.truncate(i % (len + 1)),
        _ => {}
    }
}

/// If `bytes` decode as `T`, they are the one canonical encoding of the decoded value.
fn assert_canonical_if_accepted<T>(bytes: &[u8]) -> Result<(), TestCaseError>
where
    T: Serialize + for<'de> Deserialize<'de>,
{
    if let Ok(value) = from_slice::<T>(bytes) {
        prop_assert_eq!(to_vec(&value).unwrap(), bytes);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn round_trip_is_identity(value in sample()) {
        let bytes = to_vec(&value).unwrap();
        let decoded: Sample = from_slice(&bytes).unwrap();
        prop_assert_eq!(&decoded, &value);
        prop_assert_eq!(to_vec(&decoded).unwrap(), bytes);
    }

    #[test]
    fn mutated_encodings_never_panic_and_stay_canonical(
        value in sample(),
        edits in vec(mutation(), 1..4),
    ) {
        let mut bytes = to_vec(&value).unwrap();
        for edit in &edits {
            apply(&mut bytes, edit);
        }
        assert_canonical_if_accepted::<Sample>(&bytes)?;
    }

    #[test]
    fn arbitrary_bytes_never_panic_and_accepted_input_is_canonical(
        bytes in vec(any::<u8>(), 0..64),
    ) {
        assert_canonical_if_accepted::<Vec<Item>>(&bytes)?;
        assert_canonical_if_accepted::<BTreeMap<u16, Option<String>>>(&bytes)?;
        assert_canonical_if_accepted::<(u64, i64, char, bool)>(&bytes)?;
        assert_canonical_if_accepted::<Item>(&bytes)?;
        assert_canonical_if_accepted::<Sample>(&bytes)?;
    }

    #[test]
    fn hash_maps_encode_independently_of_insertion_order(
        map in hash_map(".{0,6}", any::<u32>(), 0..12),
    ) {
        let sorted: BTreeMap<_, _> = map.clone().into_iter().collect();
        let rebuilt: HashMap<_, _> = sorted.clone().into_iter().rev().collect();
        let bytes = to_vec(&map).unwrap();
        prop_assert_eq!(&bytes, &to_vec(&sorted).unwrap());
        prop_assert_eq!(&bytes, &to_vec(&rebuilt).unwrap());
        let decoded: BTreeMap<String, u32> = from_slice(&bytes).unwrap();
        prop_assert_eq!(decoded, sorted);
    }
}
