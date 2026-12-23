//! JSON carried in RCE, for sealed values no Rust type declares: the arguments and output of an
//! operation the build knows only by name, and register values (§6.4, §6.5, §6.13).
//!
//! RCE is not self-describing, so a value encoded as whatever JSON type it happens to have cannot
//! be read back. [`JsonDocument`] names its own form and tags every value. Its bytes also feed the
//! arguments digest of an approval (§6.9) and the arguments commitment and effect derivation of an
//! attempt (§10.3), so one JSON value has exactly one encoding: object keys are sorted, and a
//! number is its exact decimal value, whatever its spelling.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The form of a [`JsonDocument`], encoded as its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JsonForm {
    /// The first form.
    #[serde(rename = "rtk.json-value/1")]
    V1,
}

/// One JSON value in its canonical form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonDocument {
    /// Always the current form; part of the bytes, so a digest over them covers it.
    pub form: JsonForm,
    /// The value.
    pub value: JsonValue,
}

impl JsonDocument {
    /// How every encoded document begins: a map of two fields, `form` with its fixed value, then
    /// the key `value`. A reader of raw arguments (an extension, a peer in another language)
    /// recognizes the form by these bytes. The SDK never seals typed arguments that begin so.
    pub const PREFIX: &'static [u8] = b"\x02\x04form\x10rtk.json-value/1\x05value";

    /// A document holding `value`.
    pub fn new(value: JsonValue) -> Self {
        JsonDocument {
            form: JsonForm::V1,
            value,
        }
    }
}

/// A JSON value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JsonValue {
    /// `null`.
    Null,
    /// `true` or `false`.
    Boolean(bool),
    /// A number, by value.
    Number(Decimal),
    /// A string.
    Text(String),
    /// An array.
    List(Vec<JsonValue>),
    /// An object; its keys are unique and sorted.
    Object(BTreeMap<String, JsonValue>),
}

/// The exact value `digits × 10^exponent`, in lowest terms: `digits` does not end in zero, and
/// zero itself is `0 × 10^0`. So `100`, `1e2` and `100.0` are one value with one encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawDecimal")]
pub struct Decimal {
    digits: i128,
    exponent: i64,
}

#[derive(Deserialize)]
struct RawDecimal {
    digits: i128,
    exponent: i64,
}

impl TryFrom<RawDecimal> for Decimal {
    type Error = &'static str;

    fn try_from(raw: RawDecimal) -> Result<Self, Self::Error> {
        let lowest = if raw.digits == 0 {
            raw.exponent == 0
        } else {
            raw.digits % 10 != 0
        };
        if !lowest {
            return Err("decimal is not in lowest terms");
        }
        Ok(Decimal {
            digits: raw.digits,
            exponent: raw.exponent,
        })
    }
}

impl Decimal {
    /// The value of a JSON number token. `None` when `text` is not one, or when it needs more
    /// digits than this form holds: it is never rounded.
    pub fn parse(text: &str) -> Option<Self> {
        let (negative, unsigned) = match text.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
            Some((mantissa, exponent)) => (mantissa, exponent.parse::<i64>().ok()?),
            None => (unsigned, 0),
        };
        let (whole, fraction) = match mantissa.split_once('.') {
            Some((_, "")) => return None,
            Some(parts) => parts,
            None => (mantissa, ""),
        };
        if whole.is_empty()
            || !whole
                .bytes()
                .chain(fraction.bytes())
                .all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let digits = [whole, fraction].concat();
        let significant = digits.trim_end_matches('0');
        if significant.is_empty() {
            return Some(Decimal {
                digits: 0,
                exponent: 0,
            });
        }
        let dropped = i64::try_from(digits.len() - significant.len()).ok()?;
        let exponent = exponent
            .checked_sub(i64::try_from(fraction.len()).ok()?)?
            .checked_add(dropped)?;
        let magnitude: i128 = significant.trim_start_matches('0').parse().ok()?;
        Some(Decimal {
            digits: if negative { -magnitude } else { magnitude },
            exponent,
        })
    }

    /// A JSON number token of this value: an integer without a point or an exponent where it has
    /// at most 39 digits, `<digits>e<exponent>` otherwise.
    pub fn to_json(self) -> String {
        match usize::try_from(self.exponent) {
            Ok(zeros) if zeros <= 38 => format!("{}{}", self.digits, "0".repeat(zeros)),
            _ => format!("{}e{}", self.digits, self.exponent),
        }
    }
}
