//! JSON in RCE (PRD §6.4, §6.9, §10.3): one value, one encoding, recognizable, never rounded.
use proptest::prelude::*;
use rtk_proto::{Decimal, JsonDocument, JsonForm, JsonValue};
use std::collections::BTreeMap;

fn number(text: &str) -> Decimal {
    Decimal::parse(text).unwrap_or_else(|| panic!("{text}"))
}

#[test]
fn a_document_has_fixed_bytes_and_begins_with_its_form() {
    let document = JsonDocument::new(JsonValue::Object(BTreeMap::from([
        ("b".into(), JsonValue::Boolean(true)),
        (
            "a".into(),
            JsonValue::List(vec![
                JsonValue::Null,
                JsonValue::Number(number("-1.50")),
                JsonValue::Text("x".into()),
            ]),
        ),
    ])));
    let bytes = rtk_codec::to_vec(&document).unwrap();
    let mut expected = JsonDocument::PREFIX.to_vec();
    expected.extend_from_slice(b"\x06object\x02\x01a\x04list\x03\x04null\x06number");
    // {digits: -15, exponent: -1}, zigzag varints.
    expected.extend_from_slice(b"\x02\x06digits\x1d\x08exponent\x01");
    expected.extend_from_slice(b"\x04text\x01x\x01b\x07boolean\x01");
    assert_eq!(bytes, expected);
    assert_eq!(
        rtk_codec::from_slice::<JsonDocument>(&bytes).unwrap(),
        document
    );

    // Another form is not this one.
    #[derive(serde::Serialize)]
    struct Other {
        form: &'static str,
        value: JsonValue,
    }
    let other = rtk_codec::to_vec(&Other {
        form: "rtk.json-value/2",
        value: JsonValue::Null,
    })
    .unwrap();
    assert!(!other.starts_with(JsonDocument::PREFIX));
    assert!(rtk_codec::from_slice::<JsonDocument>(&other).is_err());
    assert_eq!(document.form, JsonForm::V1);
}

#[test]
fn a_number_is_its_value_whatever_its_spelling() {
    for same in [
        &["100", "1e2", "1E+2", "100.0", "0.1e3", "10000e-2"][..],
        &["0", "-0", "0.0", "0e9", "-0.00e-7"],
        &["0.1", "1e-1", "0.10", "10e-2"],
        &["-18446744073709551615", "-18446744073709551615.0"],
    ] {
        let first = number(same[0]);
        for spelling in same {
            assert_eq!(number(spelling), first, "{spelling}");
        }
        assert_eq!(number(&first.to_json()), first);
    }
    assert_ne!(number("0.1"), number("0.1000000000000000055"));
    assert_eq!(number("1e2").to_json(), "100");
    for text in [
        "", "-", ".5", "1.", "1e", "e5", "0x1", "NaN", "inf", "1 ", "--1",
    ] {
        assert_eq!(Decimal::parse(text), None, "{text:?}");
    }
    // More digits than the form holds are refused, not rounded.
    assert_eq!(Decimal::parse(&"9".repeat(60)), None);
    assert_eq!(Decimal::parse("1e99999999999999999999"), None);
}

#[test]
fn a_second_encoding_of_a_number_does_not_decode() {
    #[derive(serde::Serialize)]
    struct Raw {
        digits: i128,
        exponent: i64,
    }
    for (digits, exponent) in [(10, 0), (100, -2), (0, 1), (-20, 3)] {
        let bytes = rtk_codec::to_vec(&Raw { digits, exponent }).unwrap();
        assert!(
            rtk_codec::from_slice::<Decimal>(&bytes).is_err(),
            "{digits}e{exponent}"
        );
    }
}

proptest! {
    #[test]
    fn every_parsed_number_survives_its_own_token(text in "-?[0-9]{1,20}(\\.[0-9]{1,15})?([eE][+-]?[0-9]{1,3})?") {
        let value = number(&text);
        prop_assert_eq!(number(&value.to_json()), value);
        let bytes = rtk_codec::to_vec(&value).unwrap();
        prop_assert_eq!(rtk_codec::from_slice::<Decimal>(&bytes).unwrap(), value);
    }

    #[test]
    fn parsing_never_panics(text in ".{0,64}", bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let _ = Decimal::parse(&text);
        let _ = rtk_codec::from_slice::<JsonDocument>(&bytes);
        let _ = rtk_codec::from_slice::<JsonDocument>(&[JsonDocument::PREFIX, &bytes].concat());
    }
}
