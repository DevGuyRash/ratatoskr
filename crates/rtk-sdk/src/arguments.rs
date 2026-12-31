//! The one encoder and decoder of the JSON a surface supplies for sealed typed values (PRD §6.4,
//! §6.5, §6.13): request arguments, result outputs and register values.
//!
//! An operation whose arguments have a Rust type is encoded as that type's RCE, which its executor
//! decodes. Everything else is an [`rtk_proto::JsonDocument`], which any reader can decode and
//! which begins with [`JsonDocument::PREFIX`], so the two are never confused. The bytes feed an
//! approval's arguments digest (§6.9) and an attempt's commitment and effect derivation (§10.3):
//! one JSON value has one encoding here, and what cannot be held exactly is refused.
use crate::{Endpoint, Result, SdkError};
use rtk_proto::{Decimal, JsonDocument, JsonValue};
use rtk_types::Outcome;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

/// The primitive schema an extension may name for its operation's arguments.
pub(crate) const SCALAR_U64: &str = "rtk.scalar.u64/1";

/// A sealed value as a reader can use it.
#[derive(Clone, Debug, PartialEq)]
pub enum DecodedValue {
    /// The operation declares a type, named by `schema`, and the bytes are a value of it.
    Typed { schema: String, value: Value },
    /// JSON as its sender supplied it. No schema was checked.
    Json(Value),
    /// Bytes this build cannot interpret.
    Opaque(Vec<u8>),
}

/// How the arguments of one typed operation are read from and written as JSON.
struct Codec {
    encode: fn(Value) -> Option<Vec<u8>>,
    decode: fn(&[u8]) -> Option<Value>,
}

const fn typed<T: Serialize + DeserializeOwned>() -> Codec {
    Codec {
        encode: |json| {
            let value: T = serde_json::from_value(json.clone()).ok()?;
            // A field the type does not have, or a set given out of order, is refused, not dropped.
            (serde_json::to_value(&value).ok()? == json).then_some(())?;
            rtk_codec::to_vec(&value).ok()
        },
        decode: |bytes| serde_json::to_value(rtk_codec::from_slice::<T>(bytes).ok()?).ok(),
    }
}

fn codec(op: &str, schema: &str) -> Option<Codec> {
    Some(match op {
        "fork" | "cross-post" => typed::<crate::ExportSelection>(),
        "declassify" => typed::<crate::ArchivePlan>(),
        crate::BRIDGE_ATTACH_OP => typed::<crate::BridgeAttachment>(),
        crate::REPORT_OPERATION => typed::<crate::ReportPlan>(),
        crate::WATCH_OPERATION => typed::<crate::ObservedError>(),
        op if op.starts_with("link:create:") => typed::<rtk_links::machine::Declaration>(),
        _ if schema == SCALAR_U64 => typed::<u64>(),
        _ => return None,
    })
}

/// Encode JSON that no operation declares a type for: a result's output or a register's value.
/// Refused as `malformed` when a number cannot be held exactly or the value nests too deeply.
pub fn encode_json(value: &Value) -> Result<Vec<u8>> {
    let document = JsonDocument::new(from_json(value, 0)?);
    let bytes = rtk_codec::to_vec(&document)?;
    // What is sealed is what a reader decodes, within the decoder's limits.
    match decode_json(&bytes) {
        Some(_) => Ok(bytes),
        None => Err(Outcome::Malformed.into()),
    }
}

/// Decode a value [`encode_json`] produced; `None` for any other bytes.
pub fn decode_json(bytes: &[u8]) -> Option<Value> {
    if !bytes.starts_with(JsonDocument::PREFIX) {
        return None;
    }
    to_json(rtk_codec::from_slice::<JsonDocument>(bytes).ok()?.value)
}

/// `value` as a reader gets it back: keys sorted, numbers in their one spelling.
pub fn canonical_json(value: &Value) -> Result<Value> {
    decode_json(&encode_json(value)?).ok_or(SdkError::Outcome(Outcome::Malformed))
}

impl Endpoint {
    /// Encode the JSON arguments of `op` for [`crate::RequestSpec::args`]: as the type the
    /// operation declares, or as self-describing JSON. `malformed` when they do not fit the type.
    pub fn encode_arguments(&self, op: &str, arguments: &Value) -> Result<Vec<u8>> {
        let descriptor = self.inner.registry.resolve(op);
        if let Some(schema) = &descriptor.arguments_schema
            && !matches(schema, arguments)
        {
            return Err(SdkError::Outcome(Outcome::Malformed));
        }
        let schema = descriptor.args_schema_id;
        let Some(codec) = codec(op, &schema) else {
            return encode_json(arguments);
        };
        let bytes = (codec.encode)(canonical_json(arguments)?)
            .filter(|bytes| !bytes.starts_with(JsonDocument::PREFIX));
        bytes.ok_or(SdkError::Outcome(Outcome::Malformed))
    }

    /// Read the arguments of `op` from a request or an approval request. The value is what its
    /// sender supplied: it carries no authority, and only [`DecodedValue::Typed`] was checked
    /// against a type.
    pub fn decode_arguments(&self, op: &str, bytes: &[u8]) -> DecodedValue {
        decode(&self.inner.registry, op, bytes)
    }
}

/// Whether `value` matches the JSON schema a module declares. A schema that is none matches nothing.
fn matches(schema: &str, value: &Value) -> bool {
    serde_json::from_str(schema)
        .ok()
        .and_then(|schema| jsonschema::validator_for(&schema).ok())
        .is_some_and(|validator| validator.is_valid(value))
}

/// Whether `schema` can check arguments: a JSON schema that refers to nothing outside itself.
pub fn is_arguments_schema(schema: &str) -> bool {
    serde_json::from_str(schema)
        .is_ok_and(|schema: Value| jsonschema::validator_for(&schema).is_ok())
}

/// Whether the arguments of a request for `op` are what the operation's module declares (§6.4).
/// An operation without a declared schema takes any, as the bytes its owner decodes.
pub(crate) fn fit(registry: &rtk_policy::OperationRegistry, op: &str, bytes: &[u8]) -> bool {
    let Some(schema) = registry.resolve(op).arguments_schema else {
        return true;
    };
    match decode(registry, op, bytes) {
        DecodedValue::Typed { value, .. } | DecodedValue::Json(value) => matches(&schema, &value),
        DecodedValue::Opaque(_) => false,
    }
}

pub(crate) fn decode(
    registry: &rtk_policy::OperationRegistry,
    op: &str,
    bytes: &[u8],
) -> DecodedValue {
    let schema = registry.resolve(op).args_schema_id;
    match codec(op, &schema).and_then(|codec| (codec.decode)(bytes)) {
        Some(value) => DecodedValue::Typed { schema, value },
        None => decode_untyped(bytes),
    }
}

/// Read a result's output or a register's value.
pub fn decode_untyped(bytes: &[u8]) -> DecodedValue {
    decode_json(bytes).map_or_else(|| DecodedValue::Opaque(bytes.to_vec()), DecodedValue::Json)
}

/// Each JSON level is two RCE levels, so nothing deeper decodes; the bound keeps this recursion
/// off a deep value.
const MAX_JSON_DEPTH: u32 = rtk_codec::Limits::DEFAULT.max_depth / 2;

fn from_json(value: &Value, depth: u32) -> Result<JsonValue> {
    if depth > MAX_JSON_DEPTH {
        return Err(Outcome::Malformed.into());
    }
    Ok(match value {
        Value::Null => JsonValue::Null,
        Value::Bool(value) => JsonValue::Boolean(*value),
        Value::Number(number) => JsonValue::Number(
            Decimal::parse(&number.to_string()).ok_or(SdkError::Outcome(Outcome::Malformed))?,
        ),
        Value::String(text) => JsonValue::Text(text.clone()),
        Value::Array(items) => JsonValue::List(
            items
                .iter()
                .map(|item| from_json(item, depth + 1))
                .collect::<Result<_>>()?,
        ),
        Value::Object(fields) => JsonValue::Object(
            fields
                .iter()
                .map(|(key, value)| Ok((key.clone(), from_json(value, depth + 1)?)))
                .collect::<Result<_>>()?,
        ),
    })
}

/// `None` when a number is one this process would round. The decoder bounded the depth.
fn to_json(value: JsonValue) -> Option<Value> {
    Some(match value {
        JsonValue::Null => Value::Null,
        JsonValue::Boolean(value) => Value::Bool(value),
        JsonValue::Number(decimal) => {
            let number: serde_json::Number = decimal.to_json().parse().ok()?;
            (Decimal::parse(&number.to_string()) == Some(decimal)).then_some(())?;
            Value::Number(number)
        }
        JsonValue::Text(text) => Value::String(text),
        JsonValue::List(items) => {
            Value::Array(items.into_iter().map(to_json).collect::<Option<_>>()?)
        }
        JsonValue::Object(fields) => Value::Object(
            fields
                .into_iter()
                .map(|(key, value)| Some((key, to_json(value)?)))
                .collect::<Option<_>>()?,
        ),
    })
}
