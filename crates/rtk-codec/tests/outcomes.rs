//! Every RCE error maps to a typed outcome (docs/ARCHITECTURE.md §3.1 rule 2).

use rtk_codec::{Error, Limits, from_slice, from_slice_with_limits, to_vec};
use rtk_types::{HasOutcome, Outcome};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct Pair {
    a: u8,
    b: u8,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum Untagged {
    Number(u8),
}

fn outcome_text<T: std::fmt::Debug>(result: Result<T, Error>) -> String {
    result.expect_err("input is refused").outcome().to_string()
}

#[test]
fn refused_input_is_malformed() {
    assert_eq!(outcome_text(from_slice::<u16>(&[])), "malformed");
    assert_eq!(outcome_text(from_slice::<u8>(&[1, 2])), "malformed");
    assert_eq!(outcome_text(from_slice::<u16>(&[0x80, 0x00])), "malformed");
    assert_eq!(outcome_text(from_slice::<bool>(&[2])), "malformed");
    assert_eq!(
        outcome_text(from_slice::<Pair>(&[2, 1, b'b', 1, 1, b'a', 1])),
        "malformed"
    );
    assert_eq!(outcome_text(to_vec(&f64::NAN)), "malformed");
    let limits = Limits {
        max_size: 1,
        ..Limits::DEFAULT
    };
    assert_eq!(
        outcome_text(from_slice_with_limits::<Pair>(
            &[2, 1, b'a', 1, 1, b'b', 1],
            limits
        )),
        "malformed"
    );
}

#[test]
fn a_type_rce_cannot_code_is_a_definite_failure() {
    assert_eq!(outcome_text(from_slice::<Untagged>(&[1])), "failed");
}

#[test]
fn every_variant_has_its_outcome() {
    let malformed = [
        Error::UnexpectedEnd,
        Error::TrailingBytes(1),
        Error::NonMinimalVarint,
        Error::VarintOverflow,
        Error::InvalidBool(2),
        Error::InvalidOptionTag(2),
        Error::InvalidUtf8,
        Error::InvalidChar(0xD800),
        Error::NaN,
        Error::UnsortedKeys,
        Error::DuplicateKey,
        Error::UnknownField("x".into()),
        Error::MissingField("x"),
        Error::FieldCount {
            expected: 1,
            found: 2,
        },
        Error::UnknownVariant("X".into()),
        Error::NonCanonical,
        Error::LengthMismatch,
        Error::TooLarge { size: 2, limit: 1 },
        Error::TooDeep(1),
        Error::SequenceTooLong { len: 2, limit: 1 },
        Error::Custom("message".into()),
    ];
    for error in malformed {
        assert_eq!(error.outcome(), Outcome::Malformed, "{error:?}");
    }
    assert_eq!(
        Error::Unsupported("deserialize_any").outcome(),
        Outcome::Failed
    );
}
