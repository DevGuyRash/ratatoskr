//! CloudEvents 1.0 structured JSON envelopes used by ping and egress webhooks.

use crate::error::{Error, Result};
use rtk_types::{MessageRef, Timestamp};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// The structured JSON media type required for CloudEvents HTTP delivery.
pub const CONTENT_TYPE: &str = "application/cloudevents+json; charset=utf-8";
/// The Ratatoskr ping event type.
pub const ACTIVITY_TYPE: &str = "ratatoskr.activity";
/// The Ratatoskr egress event type.
pub const EGRESS_TYPE: &str = "ratatoskr.message";

/// The fixed §17.3 activity envelope; no arbitrary CloudEvents extensions.
#[derive(Serialize)]
pub struct PingEvent {
    specversion: &'static str,
    id: String,
    source: String,
    #[serde(rename = "type")]
    event_type: &'static str,
    time: String,
    data: PingData,
}
impl PingEvent {
    pub fn to_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| Error::malformed("ping serialization"))
    }
}

/// The fixed §17.3 plaintext export envelope.
#[derive(Serialize)]
pub struct EgressEvent {
    specversion: &'static str,
    id: String,
    source: String,
    #[serde(rename = "type")]
    event_type: &'static str,
    time: String,
    data: EgressData,
}
impl EgressEvent {
    pub fn to_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| Error::malformed("egress serialization"))
    }
}
fn validate_attributes(id: &str, source: &str) -> Result<()> {
    crate::signing::validate_event_id(id)?;
    if source.is_empty()
        || source.len() > 2048
        || source.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Error::malformed("event source"));
    }
    Ok(())
}
pub fn egress_event(
    id: &str,
    source: &str,
    created: Timestamp,
    data: EgressData,
) -> Result<EgressEvent> {
    validate_attributes(id, source)?;
    Ok(EgressEvent {
        specversion: "1.0",
        id: id.into(),
        source: source.into(),
        event_type: EGRESS_TYPE,
        time: format_timestamp(created)?,
        data,
    })
}

/// The same envelope as a signer reads it back.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressWire {
    specversion: String,
    id: String,
    source: String,
    #[serde(rename = "type")]
    event_type: String,
    time: String,
    data: EgressData,
}
/// Whether `bytes` are exactly the egress envelope of event `id`, as [`EgressEvent::to_json`]
/// writes it: every field typed, none added, and marked untrusted. A custodian that signs a whole
/// event with a shared secret signs nothing else (§7.11 "The object").
pub fn check_egress(id: &str, bytes: &[u8]) -> Result<()> {
    let event: EgressWire =
        serde_json::from_slice(bytes).map_err(|_| Error::malformed("egress envelope"))?;
    validate_attributes(&event.id, &event.source)?;
    parse_timestamp(&event.time)?;
    if event.id != id
        || event.specversion != "1.0"
        || event.event_type != EGRESS_TYPE
        || event.data.trust != "untrusted"
        || serde_json::to_vec(&event).map_err(|_| Error::malformed("egress envelope"))? != bytes
    {
        return Err(Error::malformed("egress envelope"));
    }
    Ok(())
}

/// The content-free data carried by a ping. One about something burn-classed tells only that there
/// was activity: it leaves out `cursor`, `kind` and `wake_granted`.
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
    /// Registrant-selected: the highest wake level the broker granted for what it is about, omitted
    /// for burned content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_granted: Option<rtk_types::WakeLevel>,
}

/// Build a content-free `ratatoskr.activity` ping.
pub fn ping_event(
    event_id: impl Into<String>,
    broker_source: impl Into<String>,
    time: Timestamp,
    data: PingData,
    burned: bool,
) -> Result<PingEvent> {
    let mut data = data;
    if burned {
        data.cursor = None;
        data.kind = None;
        data.wake_granted = None;
    }
    let id = event_id.into();
    let source = broker_source.into();
    validate_attributes(&id, &source)?;
    Ok(PingEvent {
        specversion: "1.0",
        id,
        source,
        event_type: ACTIVITY_TYPE,
        time: format_timestamp(time)?,
        data,
    })
}

/// Egress data shape. The message text is explicitly untrusted and the ledger reference is
/// retained so downstream systems cannot mistake a webhook for an authority-bearing frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressData {
    /// Rendered message text.
    pub text: String,
    /// What kind of message it was, so that a request does not read as prose.
    pub kind: String,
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
        kind: impl Into<String>,
        provenance: impl Into<String>,
        message_ref: MessageRef,
        disclosure_ledger_id: rtk_proto::LedgerId,
    ) -> Self {
        Self {
            text: text.into(),
            kind: kind.into(),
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
                wake_granted: Some(rtk_types::WakeLevel::Normal),
            },
            true,
        )
        .unwrap();
        let bytes = event.to_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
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
