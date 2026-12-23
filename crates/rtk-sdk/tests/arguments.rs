//! JSON a surface supplies is sealed so that any reader gets it back, in one encoding (PRD §6.4,
//! §6.9, §10.3).
use rtk_proto::JsonDocument;
use rtk_sdk::{DecodedValue, canonical_json, decode_json, decode_untyped, encode_json};
use rtk_types::{HasOutcome, Outcome};
use serde_json::{Value, json};

fn parsed(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[test]
fn a_reader_gets_back_what_was_supplied() {
    for value in [
        json!(null),
        json!(true),
        json!("text"),
        json!([]),
        json!({}),
        json!({"n": 1, "t": true, "list": [1, "1", null, {"deep": [0.5, -3, 1e300]}]}),
        json!({"max": u64::MAX, "min": i64::MIN, "exact": 0.1}),
    ] {
        let bytes = encode_json(&value).unwrap();
        assert!(bytes.starts_with(JsonDocument::PREFIX));
        assert_eq!(decode_json(&bytes), Some(value.clone()));
        assert_eq!(decode_untyped(&bytes), DecodedValue::Json(value));
    }
}

#[test]
fn one_value_has_one_encoding() {
    let spellings = [
        r#"{"a":{"x":100,"y":0.5},"b":[0]}"#,
        r#"{"b":[-0.0],"a":{"y":5e-1,"x":1e2}}"#,
        r#"{ "b" : [0.0], "a" : {"y":0.50, "x":100.0} }"#,
    ];
    let first = encode_json(&parsed(spellings[0])).unwrap();
    for spelling in spellings {
        assert_eq!(encode_json(&parsed(spelling)).unwrap(), first, "{spelling}");
    }
    assert_eq!(
        canonical_json(&parsed(spellings[1])).unwrap(),
        parsed(spellings[0])
    );
    // Values the old encoding could not tell apart.
    assert_ne!(
        encode_json(&json!({"n": 1})).unwrap(),
        encode_json(&json!({"n": true})).unwrap()
    );
}

#[test]
fn bytes_of_another_form_are_shown_as_they_are() {
    let old = rtk_codec::to_vec(&json!({"text": "work"})).unwrap();
    assert_eq!(decode_json(&old), None);
    assert_eq!(decode_untyped(&old), DecodedValue::Opaque(old.clone()));
    // Damaged bytes that begin like the form are not guessed at.
    let mut cut = encode_json(&json!({"text": "work"})).unwrap();
    cut.pop();
    assert_eq!(decode_untyped(&cut), DecodedValue::Opaque(cut.clone()));
}

#[test]
fn a_value_no_reader_could_decode_is_refused_when_it_is_sent() {
    let nested = |levels: usize| parsed(&("[".repeat(levels) + &"]".repeat(levels)));
    encode_json(&nested(25)).unwrap();
    assert_eq!(
        encode_json(&nested(100)).unwrap_err().outcome(),
        Outcome::Malformed
    );
}
