//! Decoding refuses everything that is not the canonical encoding, with a typed error.

use std::collections::{BTreeMap, BTreeSet};

use rtk_codec::{
    Error, Limits, from_slice, from_slice_with_limits, read_bytes, read_uvarint, to_vec,
    write_bytes, write_uvarint,
};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Pair {
    a: u8,
    b: u8,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct WithOptional {
    a: u8,
    b: Option<u8>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct OnlyA {
    a: u8,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct AC {
    a: u8,
    c: u8,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
enum Old {
    Kept,
    Removed,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
enum New {
    Kept,
}

#[test]
fn non_minimal_varints_are_refused() {
    assert_eq!(
        from_slice::<u16>(&[0x80, 0x00]),
        Err(Error::NonMinimalVarint)
    );
    assert_eq!(
        from_slice::<u64>(&[0x81, 0x00]),
        Err(Error::NonMinimalVarint)
    );
    // The struct field count is a varint too.
    assert_eq!(
        from_slice::<OnlyA>(&[0x81, 0x00, 0x01, b'a', 0x01]),
        Err(Error::NonMinimalVarint)
    );
}

#[test]
fn varints_out_of_range_are_refused() {
    assert_eq!(
        from_slice::<u16>(&[0x80, 0x80, 0x04]),
        Err(Error::VarintOverflow)
    );
    assert_eq!(
        from_slice::<u64>(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]),
        Err(Error::VarintOverflow)
    );
    assert_eq!(from_slice::<u64>(&[0xff; 11]), Err(Error::VarintOverflow));
    assert_eq!(
        from_slice::<i16>(&[0x80, 0x80, 0x04]),
        Err(Error::VarintOverflow)
    );
}

#[test]
fn unsorted_and_duplicate_keys_are_refused() {
    let good = to_vec(&Pair { a: 1, b: 2 }).unwrap();
    assert_eq!(good, [0x02, 0x01, b'a', 0x01, 0x01, b'b', 0x02]);
    let swapped = [0x02, 0x01, b'b', 0x02, 0x01, b'a', 0x01];
    assert_eq!(from_slice::<Pair>(&swapped), Err(Error::UnsortedKeys));
    let duplicate = [0x02, 0x01, b'a', 0x01, 0x01, b'a', 0x02];
    assert_eq!(from_slice::<Pair>(&duplicate), Err(Error::DuplicateKey));

    let map_unsorted = [0x02, 0x02, 0x00, 0x01, 0x00];
    assert_eq!(
        from_slice::<BTreeMap<u8, bool>>(&map_unsorted),
        Err(Error::UnsortedKeys)
    );
    let map_duplicate = [0x02, 0x01, 0x00, 0x01, 0x01];
    assert_eq!(
        from_slice::<BTreeMap<u8, bool>>(&map_duplicate),
        Err(Error::DuplicateKey)
    );
}

#[test]
fn sets_decode_only_in_their_canonical_order_without_duplicates() {
    let set: BTreeSet<u8> = [1, 2].into();
    assert_eq!(to_vec(&set).unwrap(), [0x02, 0x01, 0x02]);
    assert_eq!(from_slice::<BTreeSet<u8>>(&[0x02, 0x01, 0x02]), Ok(set));
    // Serde would build {1, 2} from both of these, so they are refused as non-canonical.
    assert_eq!(
        from_slice::<BTreeSet<u8>>(&[0x02, 0x02, 0x01]),
        Err(Error::NonCanonical)
    );
    assert_eq!(
        from_slice::<BTreeSet<u8>>(&[0x03, 0x01, 0x02, 0x02]),
        Err(Error::NonCanonical)
    );
    assert_eq!(
        from_slice::<BTreeSet<u8>>(&[0x02, 0x01, 0x01]),
        Err(Error::NonCanonical)
    );
}

#[test]
fn hand_framed_fields_read_back_with_the_decoders_checks() {
    let mut framed = Vec::new();
    write_uvarint(&mut framed, 300);
    write_bytes(&mut framed, b"key");
    let mut input = &framed[..];
    assert_eq!(read_uvarint(&mut input), Ok(300));
    assert_eq!(read_bytes(&mut input), Ok(&b"key"[..]));
    assert!(input.is_empty());

    assert_eq!(
        read_uvarint(&mut &[0x80, 0x00][..]),
        Err(Error::NonMinimalVarint)
    );
    assert_eq!(
        read_uvarint(&mut &[0xff; 11][..]),
        Err(Error::VarintOverflow)
    );
    assert_eq!(
        read_bytes(&mut &[0x05, b'a'][..]),
        Err(Error::UnexpectedEnd)
    );
    assert_eq!(read_uvarint(&mut &[][..]), Err(Error::UnexpectedEnd));
}

#[test]
fn unknown_and_missing_fields_are_refused() {
    // An extra field.
    let pair = to_vec(&Pair { a: 1, b: 2 }).unwrap();
    assert_eq!(
        from_slice::<OnlyA>(&pair),
        Err(Error::FieldCount {
            expected: 1,
            found: 2
        })
    );
    // A missing field.
    let only_a = to_vec(&OnlyA { a: 1 }).unwrap();
    assert_eq!(from_slice::<Pair>(&only_a), Err(Error::MissingField("b")));
    // One that serde reads as None, and that the type always writes.
    assert_eq!(
        from_slice::<WithOptional>(&only_a),
        Err(Error::NonCanonical)
    );
    // Right count, wrong name.
    let ac = to_vec(&AC { a: 1, c: 3 }).unwrap();
    assert_eq!(
        from_slice::<Pair>(&ac),
        Err(Error::UnknownField("c".into()))
    );
}

#[test]
fn unknown_variants_are_refused() {
    let removed = to_vec(&Old::Removed).unwrap();
    assert_eq!(
        from_slice::<New>(&removed),
        Err(Error::UnknownVariant("Removed".into()))
    );
    assert_eq!(
        from_slice::<New>(&to_vec(&Old::Kept).unwrap()),
        Ok(New::Kept)
    );
}

#[test]
fn trailing_and_truncated_input_is_refused() {
    assert_eq!(from_slice::<u8>(&[1, 2]), Err(Error::TrailingBytes(1)));
    assert_eq!(
        from_slice::<String>(&[0x05, b'a']),
        Err(Error::UnexpectedEnd)
    );
    assert_eq!(from_slice::<u32>(&[0x80]), Err(Error::UnexpectedEnd));
    assert_eq!(from_slice::<Pair>(&[]), Err(Error::UnexpectedEnd));
}

#[test]
fn invalid_scalars_are_refused() {
    assert_eq!(from_slice::<bool>(&[2]), Err(Error::InvalidBool(2)));
    assert_eq!(
        from_slice::<Option<u8>>(&[2, 0]),
        Err(Error::InvalidOptionTag(2))
    );
    assert_eq!(from_slice::<String>(&[0x01, 0xff]), Err(Error::InvalidUtf8));
    // U+D800 is a surrogate, not a scalar value: 0xd800 = 0x80 0xb0 0x03.
    assert_eq!(
        from_slice::<char>(&[0x80, 0xb0, 0x03]),
        Err(Error::InvalidChar(0xd800))
    );
}

#[test]
fn nan_is_refused_in_both_directions() {
    assert_eq!(to_vec(&f64::NAN), Err(Error::NaN));
    assert_eq!(to_vec(&f32::NAN), Err(Error::NaN));
    let nan_bits = f64::NAN.to_bits().to_be_bytes();
    assert_eq!(from_slice::<f64>(&nan_bits), Err(Error::NaN));
}

#[test]
fn limits_are_enforced() {
    let limits = Limits {
        max_size: 8,
        max_depth: 3,
        max_seq_len: 4,
    };
    let big = to_vec(&vec![0u8; 16]).unwrap();
    assert_eq!(
        from_slice_with_limits::<Vec<u8>>(&big, limits),
        Err(Error::TooLarge { size: 17, limit: 8 })
    );

    let five = to_vec(&vec![(); 5]).unwrap();
    assert_eq!(five, [0x05]);
    assert_eq!(
        from_slice_with_limits::<Vec<()>>(&five, limits),
        Err(Error::SequenceTooLong { len: 5, limit: 4 })
    );

    let deep = to_vec(&vec![vec![vec![vec![1u8]]]]).unwrap();
    assert_eq!(
        from_slice_with_limits::<Vec<Vec<Vec<Vec<u8>>>>>(&deep, limits),
        Err(Error::TooDeep(3))
    );
    let shallow = to_vec(&vec![vec![vec![1u8]]]).unwrap();
    assert!(from_slice_with_limits::<Vec<Vec<Vec<u8>>>>(&shallow, limits).is_ok());

    // A claimed billion-element sequence fails on its count, before any allocation.
    assert_eq!(
        from_slice::<Vec<()>>(&[0x80, 0x94, 0xeb, 0xdc, 0x03]),
        Err(Error::SequenceTooLong {
            len: 1_000_000_000,
            limit: Limits::DEFAULT.max_seq_len
        })
    );
}

#[test]
fn self_describing_types_are_unsupported() {
    #[derive(Debug, Serialize, Deserialize)]
    #[serde(untagged)]
    enum Loose {
        Number(u8),
    }
    let bytes = to_vec(&Loose::Number(1)).unwrap();
    assert!(matches!(
        from_slice::<Loose>(&bytes),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn encoder_refuses_maps_with_duplicate_encoded_keys() {
    struct Twice;
    impl Serialize for Twice {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut map = serializer.serialize_map(Some(2))?;
            map.serialize_entry("k", &1u8)?;
            map.serialize_entry("k", &2u8)?;
            map.end()
        }
    }
    assert_eq!(to_vec(&Twice), Err(Error::DuplicateKey));
}
