//! CloudEvents 1.0 structured JSON envelopes used by ping and egress webhooks.

use crate::error::{Error, Result};
use rtk_types::{MessageRef, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// The structured JSON media type required for CloudEvents HTTP delivery.
pub const CONTENT_TYPE: &str = "application/cloudevents+json; charset=utf-8";
/// The Ratatoskr ping event type.
pub const ACTIVITY_TYPE: &str = "ratatoskr.activity";

/// A CloudEvents 1.0 structured JSON event. Extension attributes are kept in a separate map so
/// callers cannot accidentally put registrant-controlled fields into the fixed envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CloudEvent {
    /// CloudEvents version.
    pub specversion: String,
    /// Event identity, unique within `source`.
    pub id: String,
    /// URI-reference identifying the producer.
    pub source: String,
    /// Event type.
    #[serde(rename = "type")]
    pub event_type: String,
    /// Optional content type for `data`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datacontenttype: Option<String>,
    /// Optional schema URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataschema: Option<String>,
    /// Optional subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Optional RFC 3339 creation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// JSON event data. This and `data_base64` are mutually exclusive; both can be absent.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_data"
    )]
    pub data: Option<Value>,
    /// Binary event data represented by standard padded base64.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_base64"
    )]
    pub data_base64: Option<String>,
    /// Lowercase extension attributes.
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

impl CloudEvent {
    /// Construct a JSON-data CloudEvent with an injected creation time.
    pub fn new<D: Serialize>(
        id: impl Into<String>,
        source: impl Into<String>,
        event_type: impl Into<String>,
        time: Timestamp,
        data: D,
    ) -> Result<Self> {
        let data = serde_json::to_value(data).map_err(|_| Error::malformed("event data"))?;
        let event = Self {
            specversion: "1.0".to_owned(),
            id: id.into(),
            source: source.into(),
            event_type: event_type.into(),
            datacontenttype: None,
            dataschema: None,
            subject: None,
            time: Some(format_timestamp(time)?),
            data: Some(data),
            data_base64: None,
            extensions: BTreeMap::new(),
        };
        event.validate()?;
        Ok(event)
    }

    /// Construct a binary-data CloudEvent. The envelope remains JSON while `data_base64` carries
    /// the exact bytes.
    pub fn with_base64(
        id: impl Into<String>,
        source: impl Into<String>,
        event_type: impl Into<String>,
        time: Timestamp,
        data: &[u8],
    ) -> Result<Self> {
        let event = Self {
            specversion: "1.0".to_owned(),
            id: id.into(),
            source: source.into(),
            event_type: event_type.into(),
            datacontenttype: None,
            dataschema: None,
            subject: None,
            time: Some(format_timestamp(time)?),
            data: None,
            data_base64: Some(data_encoding::BASE64.encode(data)),
            extensions: BTreeMap::new(),
        };
        event.validate()?;
        Ok(event)
    }

    /// Add one CloudEvents extension attribute. Names and JSON value types are checked now.
    pub fn with_extension(mut self, name: impl Into<String>, value: Value) -> Result<Self> {
        let name = name.into();
        validate_extension(&name, &value)?;
        self.extensions.insert(name, value);
        self.validate()?;
        Ok(self)
    }

    /// Validate the CloudEvents required attributes and data exclusivity.
    pub fn validate(&self) -> Result<()> {
        if self.specversion != "1.0"
            || self.id.is_empty()
            || self.source.is_empty()
            || self.event_type.is_empty()
            || self.id.len() > 512
            || self.source.len() > 2048
            || self.event_type.len() > 256
            || self
                .source
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            || url::Url::parse("https://cloudevents.invalid/")
                .and_then(|base| base.join(&self.source))
                .is_err()
        {
            return Err(Error::malformed("invalid CloudEvents required attribute"));
        }
        if self.data.is_some() && self.data_base64.is_some() {
            return Err(Error::malformed("CloudEvents data must be exclusive"));
        }
        if let Some(time) = &self.time {
            parse_timestamp(time)?;
        }
        if self
            .data_base64
            .as_ref()
            .is_some_and(|value| data_encoding::BASE64.decode(value.as_bytes()).is_err())
        {
            return Err(Error::malformed("CloudEvents binary data"));
        }
        for (name, value) in &self.extensions {
            validate_extension(name, value)?;
        }
        Ok(())
    }

    /// Serialize the validated envelope once. The returned bytes are the immutable bytes to
    /// journal and sign; callers must not parse and reserialize them between attempts.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| Error::malformed("CloudEvents serialization"))
    }

    /// Parse a structured JSON envelope without changing the received body used for signatures.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > rtk_types::defaults::INGEST_BODY_DECLARED_MAX as usize {
            return Err(Error::bound(rtk_types::Param::IngestBodyMaxSize));
        }
        let event: Self =
            serde_json::from_slice(bytes).map_err(|_| Error::malformed("CloudEvents JSON"))?;
        event.validate()?;
        Ok(event)
    }
}

/// The content-free data carried by a ping. Burn-classed pings leave `cursor` and `kind` absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingData {
    /// Subscription identifier or opaque subscription label.
    pub subscription: String,
    /// Opaque space handle, never a decrypting credential.
    pub space: String,
    /// Cursor available to a puller, omitted for burned content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<u64>,
    /// Registrant-selected metadata kind, omitted for burned content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Whether the broker granted the requested wake level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_granted: Option<bool>,
}

/// Build a content-free `ratatoskr.activity` ping.
pub fn ping_event(
    event_id: impl Into<String>,
    broker_source: impl Into<String>,
    time: Timestamp,
    data: PingData,
    burned: bool,
) -> Result<CloudEvent> {
    let mut data = data;
    if burned {
        data.cursor = None;
        data.kind = None;
    }
    CloudEvent::new(event_id, broker_source, ACTIVITY_TYPE, time, data)
}

/// Egress data shape. The message text is explicitly untrusted and the ledger reference is
/// retained so downstream systems cannot mistake a webhook for an authority-bearing frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressData {
    /// Rendered message text.
    pub text: String,
    /// Fixed trust tag required by §17.3.
    pub trust: String,
    /// Message provenance presented to the sink.
    pub provenance: String,
    /// Original message reference.
    pub message_ref: MessageRef,
    /// Disclosure-ledger entry.
    pub disclosure_ledger_id: rtk_proto::LedgerId,
    /// Advisory burn hint, never a recall guarantee.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "burn-by")]
    pub burn_by: Option<String>,
    /// Attachment handles only; bytes never appear in the egress data.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachment_handles: Vec<String>,
}

impl EgressData {
    /// Build the required untrusted egress payload.
    pub fn new(
        text: impl Into<String>,
        provenance: impl Into<String>,
        message_ref: MessageRef,
        disclosure_ledger_id: rtk_proto::LedgerId,
    ) -> Self {
        Self {
            text: text.into(),
            trust: "untrusted".to_owned(),
            provenance: provenance.into(),
            message_ref,
            disclosure_ledger_id,
            burn_by: None,
            attachment_handles: Vec::new(),
        }
    }

    /// Add the advisory burn-by timestamp.
    pub fn with_burn_by(mut self, time: Timestamp) -> Result<Self> {
        self.burn_by = Some(format_timestamp(time)?);
        Ok(self)
    }

    /// Add an attachment handle; the handle is opaque and no bytes are read here.
    pub fn with_attachment_handle(mut self, handle: impl Into<String>) -> Self {
        self.attachment_handles.push(handle.into());
        self
    }
}

/// Format an injected Ratatoskr timestamp as CloudEvents RFC 3339 UTC.
pub fn format_timestamp(timestamp: Timestamp) -> Result<String> {
    let nanos = i128::from(timestamp.as_millis()) * 1_000_000;
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .map_err(|_| Error::malformed("CloudEvents timestamp"))?
        .format(&Rfc3339)
        .map_err(|_| Error::malformed("CloudEvents timestamp"))
}

/// Parse a CloudEvents RFC 3339 timestamp into the shared injected-time type.
pub fn parse_timestamp(value: &str) -> Result<Timestamp> {
    if value.len() > 64 {
        return Err(Error::malformed("CloudEvents timestamp too long"));
    }
    let parsed = OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| Error::malformed("CloudEvents timestamp"))?;
    let nanos = u128::try_from(parsed.unix_timestamp_nanos())
        .map_err(|_| Error::malformed("CloudEvents timestamp before epoch"))?;
    let millis = nanos / 1_000_000;
    let millis = u64::try_from(millis).map_err(|_| Error::malformed("CloudEvents timestamp"))?;
    Ok(Timestamp::from_millis(millis))
}

fn validate_extension(name: &str, value: &Value) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        || matches!(
            name,
            "specversion"
                | "id"
                | "source"
                | "type"
                | "datacontenttype"
                | "dataschema"
                | "subject"
                | "time"
                | "data"
                | "data_base64"
        )
        || !match value {
            Value::String(_) | Value::Bool(_) => true,
            Value::Number(n) => n.as_i64().is_some_and(|n| i32::try_from(n).is_ok()),
            _ => false,
        }
    {
        return Err(Error::malformed("invalid CloudEvents extension"));
    }
    Ok(())
}

/// Convert a JSON object to an extension map while checking all keys and values.
pub fn extensions_from_object(object: &Map<String, Value>) -> Result<BTreeMap<String, Value>> {
    object
        .iter()
        .map(|(name, value)| {
            validate_extension(name, value)?;
            Ok((name.clone(), value.clone()))
        })
        .collect()
}

fn present_data<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

fn present_base64<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_is_content_free_and_burn_strips_cursor_and_kind() {
        let event = ping_event(
            "evt_1",
            "https://broker.example/",
            Timestamp::from_millis(1_614_265_330_123),
            PingData {
                subscription: "sub".to_owned(),
                space: "space".to_owned(),
                cursor: Some(42),
                kind: Some("message".to_owned()),
                wake_granted: Some(true),
            },
            true,
        )
        .unwrap();
        let bytes = event.to_json().unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["type"], ACTIVITY_TYPE);
        assert!(parsed["data"]["cursor"].is_null());
        assert!(parsed["data"]["kind"].is_null());
        assert!(!bytes.contains(&b'\n'));
    }

    #[test]
    fn timestamp_round_trip_keeps_milliseconds() {
        let timestamp = Timestamp::from_millis(1_614_265_330_123);
        let text = format_timestamp(timestamp).unwrap();
        assert_eq!(text, "2021-02-25T15:02:10.123Z");
        assert_eq!(parse_timestamp(&text).unwrap(), timestamp);
    }
}
