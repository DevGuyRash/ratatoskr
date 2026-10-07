//! Golden vectors: the exact bytes RCE produces for representative types, and that each decodes
//! back to the same value. A change to any of these bytes is a wire-protocol change.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

/// The §4.3 frame shape: four fields whose encoded keys sort as `op`, `cap`, `body`, `corr`.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Frame {
    cap: String,
    op: String,
    corr: u64,
    body: Vec<u8>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
enum Shape {
    Unit,
    New(u8),
    Tup(u8, bool),
    Rec { z: i32 },
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct SpaceId([u8; 4]);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Marker;

#[track_caller]
fn golden<T>(value: &T, expected: &[u8])
where
    T: Serialize + for<'de> Deserialize<'de> + PartialEq + std::fmt::Debug,
{
    let encoded = rtk_codec::to_vec(value).expect("encodes");
    assert_eq!(encoded, expected, "encoding of {value:?}");
    let decoded: T = rtk_codec::from_slice(expected).expect("decodes");
    assert_eq!(&decoded, value);
}

#[test]
fn frame_struct_sorts_fields_by_encoded_key() {
    let frame = Frame {
        cap: "c/1".into(),
        op: "send".into(),
        corr: 300,
        body: vec![0xde, 0xad],
    };
    #[rustfmt::skip]
    let expected = [
        0x04,                                     // four fields
        0x02, b'o', b'p', 0x04, b's', b'e', b'n', b'd',
        0x03, b'c', b'a', b'p', 0x03, b'c', b'/', b'1',
        0x04, b'b', b'o', b'd', b'y', 0x02, 0xde, 0xad,
        0x04, b'c', b'o', b'r', b'r', 0xac, 0x02,
    ];
    golden(&frame, &expected);
}

#[test]
fn enum_variants_are_name_then_payload() {
    golden(&Shape::Unit, &[0x04, b'U', b'n', b'i', b't']);
    golden(&Shape::New(7), &[0x03, b'N', b'e', b'w', 0x07]);
    golden(&Shape::Tup(1, true), &[0x03, b'T', b'u', b'p', 0x01, 0x01]);
    golden(
        &Shape::Rec { z: -2 },
        &[0x03, b'R', b'e', b'c', 0x01, 0x01, b'z', 0x03],
    );
}

#[test]
fn option_has_an_explicit_tag() {
    golden(&Some(5u32), &[0x01, 0x05]);
    golden(&None::<u32>, &[0x00]);
    golden(&Some(()), &[0x01]);
}

#[test]
fn integers_are_minimal_varints_and_zigzag() {
    golden(&0u64, &[0x00]);
    golden(&127u64, &[0x7f]);
    golden(&128u64, &[0x80, 0x01]);
    golden(&300u16, &[0xac, 0x02]);
    golden(
        &u64::MAX,
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
    );
    golden(&-1i32, &[0x01]);
    golden(&1i32, &[0x02]);
    golden(
        &i64::MIN,
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
    );
    golden(&0xffu8, &[0xff]);
    golden(&-1i8, &[0xff]);
    golden(&true, &[0x01]);
}

#[test]
fn map_keys_sort_by_encoding_not_by_value() {
    // 256 encodes as 80 02 and 255 as ff 01, so 256 comes first.
    let map = BTreeMap::from([(255u16, true), (256u16, false)]);
    golden(&map, &[0x02, 0x80, 0x02, 0x00, 0xff, 0x01, 0x01]);
}

#[test]
fn hash_map_encodes_like_the_equal_btree_map() {
    let pairs = [("zeta", 1u32), ("a", 2), ("mm", 3), ("b", 4)];
    let hashed: HashMap<_, _> = pairs.into_iter().collect();
    let sorted: BTreeMap<_, _> = pairs.into_iter().collect();
    assert_eq!(
        rtk_codec::to_vec(&hashed).unwrap(),
        rtk_codec::to_vec(&sorted).unwrap()
    );
}

#[test]
fn byte_strings_and_fixed_arrays() {
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Bytes(#[serde(with = "serde_bytes")] Vec<u8>);

    golden(&vec![1u8, 2, 3], &[0x03, 0x01, 0x02, 0x03]);
    golden(&Bytes(vec![1, 2, 3]), &[0x03, 0x01, 0x02, 0x03]);
    golden(&SpaceId([1, 2, 3, 4]), &[0x01, 0x02, 0x03, 0x04]);
    golden(&"é".to_owned(), &[0x02, 0xc3, 0xa9]);
    golden(&'A', &[0x41]);
}

#[test]
fn units_tuples_and_floats() {
    golden(&Marker, &[]);
    golden(&(), &[]);
    golden(&(9u8, "a".to_owned()), &[0x09, 0x01, b'a']);
    golden(&1.0f64, &[0x3f, 0xf0, 0, 0, 0, 0, 0, 0]);
    golden(&-0.5f32, &[0xbf, 0x00, 0x00, 0x00]);
}

#[test]
fn write_helpers_match_the_serializer() {
    let mut framed = Vec::new();
    rtk_codec::write_bytes(&mut framed, b"ratatoskr.effect");
    rtk_codec::write_bytes(&mut framed, &[7, 8]);
    rtk_codec::write_uvarint(&mut framed, 300);
    let via_serde = rtk_codec::to_vec(&("ratatoskr.effect", &[7u8, 8][..], 300u64)).unwrap();
    assert_eq!(framed, via_serde);
}
