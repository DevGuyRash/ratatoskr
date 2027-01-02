//! Immutable payloads. Payload construction happens once, including optional age encryption;
//! retry and redrive only borrow the resulting bytes and their stored digest.
use crate::{
    Error, Result,
    cloudevents::{self, PingData},
};
use rtk_proto::LedgerId;
use rtk_types::{
    BurnClass, Generation, MessageRef, Param, RegistrationId, SecretHandleId, Timestamp, defaults,
};
use serde::{Deserialize, Serialize};
use std::io::Write;
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EventId(String);
impl EventId {
    pub fn new(id: impl Into<String>) -> Result<Self> {
        let id = id.into();
        crate::signing::validate_event_id(&id)?;
        Ok(Self(id))
    }
    pub fn egress(
        registration: RegistrationId,
        message: MessageRef,
        generation: Generation,
    ) -> Result<Self> {
        let bytes = rtk_codec::to_vec(&(registration, message, generation))
            .map_err(|_| Error::malformed("event identity"))?;
        Self::new(
            data_encoding::BASE32_NOPAD
                .encode(&rtk_crypto::sha256(&bytes))
                .to_ascii_lowercase(),
        )
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for EventId {
    type Error = Error;
    fn try_from(s: String) -> Result<Self> {
        Self::new(s)
    }
}
impl From<EventId> for String {
    fn from(id: EventId) -> Self {
        id.0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PayloadKind {
    Ping,
    Egress,
}
/// The only message renderings accepted by the egress constructor. Secret envelopes and
/// attachment keys cannot be passed as content by accident.
pub enum Content<'a> {
    Text(&'a str),
    Secret(SecretHandleId),
}
pub struct Egress<'a> {
    pub id: EventId,
    pub source: &'a str,
    pub created: Timestamp,
    pub message: MessageRef,
    pub ledger: LedgerId,
    pub provenance: &'a str,
    pub kind: &'a rtk_types::Kind,
    pub content: Content<'a>,
    pub attachment_handles: &'a [String],
    pub burn: &'a BurnClass,
    pub burn_by: Option<Timestamp>,
}
/// The `age` recipient a sink published, which its events are encrypted to.
pub fn recipient(text: &str) -> Result<rtk_crypto::ClassicAgeRecipient> {
    text.parse().map_err(|_| Error::malformed("age recipient"))
}
/// The media type of an egress payload a custodian is asked to sign whole (§7.11 "The object"):
/// the exact envelope of event `id`, or an `age` file for a public key, whose content only the
/// sink can judge. Anything else is refused.
pub fn check_egress(id: &str, payload: &[u8]) -> Result<&'static str> {
    if cloudevents::check_egress(id, payload).is_ok() {
        return Ok(cloudevents::CONTENT_TYPE);
    }
    match age::Decryptor::new(payload) {
        Ok(file) if !file.is_scrypt() => {
            crate::signing::validate_event_id(id)?;
            Ok(ENCRYPTED)
        }
        _ => Err(Error::malformed("egress payload")),
    }
}
/// An encrypted egress payload's media type.
const ENCRYPTED: &str = "application/octet-stream";
/// No mutable bytes accessor, and no Debug implementation for plaintext event data.
#[derive(Clone)]
pub struct FrozenEvent {
    id: EventId,
    bytes: Zeroizing<Vec<u8>>,
    digest: [u8; 32],
    kind: PayloadKind,
    content_type: &'static str,
    message: Option<MessageRef>,
    ledger: Option<LedgerId>,
}
impl FrozenEvent {
    pub fn ping(
        id: EventId,
        source: &str,
        created: Timestamp,
        data: PingData,
        burn_classed: bool,
    ) -> Result<Self> {
        Self::ping_with_defaults(id, source, created, data, burn_classed, &Default::default())
    }
    /// PRD §25 C1: freeze the complete fixed-schema ping under its deployment cap.
    pub fn ping_with_defaults(
        id: EventId,
        source: &str,
        created: Timestamp,
        data: PingData,
        burn_classed: bool,
        settings: &rtk_types::OperationalDefaults,
    ) -> Result<Self> {
        settings
            .validate()
            .map_err(|o| Error::new(o, "operational settings"))?;
        let event = cloudevents::ping_event(id.as_str(), source, created, data, burn_classed)?;
        let bytes = Zeroizing::new(event.to_json()?);
        Self::freeze(
            id,
            bytes,
            PayloadKind::Ping,
            cloudevents::CONTENT_TYPE,
            None,
            None,
            settings,
        )
    }
    /// Call through ComputePool in an async host: age internally draws encryption randomness.
    pub fn egress(
        input: Egress<'_>,
        age_recipient: Option<&rtk_crypto::ClassicAgeRecipient>,
    ) -> Result<Self> {
        Self::egress_with_defaults(input, age_recipient, &Default::default())
    }
    /// PRD §25 C1: oversize events are skipped and reported, never truncated.
    pub fn egress_with_defaults(
        input: Egress<'_>,
        age_recipient: Option<&rtk_crypto::ClassicAgeRecipient>,
        settings: &rtk_types::OperationalDefaults,
    ) -> Result<Self> {
        settings
            .validate()
            .map_err(|o| Error::new(o, "operational settings"))?;
        if input
            .burn
            .triggers()
            .iter()
            .any(rtk_types::BurnTrigger::is_per_principal)
        {
            return Err(Error::prohibited("PC-65"));
        }
        if !input.burn.is_none() && input.burn_by.is_none() {
            return Err(Error::policy("burn-classed egress requires burn-by"));
        }
        let text = match input.content {
            Content::Text(text) => {
                if text.len() as u64 > settings.egress_event_max_size {
                    return Err(Error::bound(Param::EgressEventMaxSize)
                        .with_skip(input.id.clone(), Some(input.message)));
                }
                text.to_owned()
            }
            Content::Secret(id) => id.to_string(),
        };
        let mut data = cloudevents::EgressData::new(
            text,
            input.kind.to_string(),
            input.provenance,
            input.message,
            input.ledger,
        );
        data.attachment_handles = input.attachment_handles.to_vec();
        if let Some(by) = input.burn_by {
            data = data.with_burn_by(by)?;
        }
        let event =
            cloudevents::egress_event(input.id.as_str(), input.source, input.created, data)?;
        let mut bytes = Zeroizing::new(event.to_json()?);
        if bytes.len() as u64 > settings.egress_event_max_size {
            return Err(Error::bound(Param::EgressEventMaxSize)
                .with_skip(input.id.clone(), Some(input.message)));
        }
        let content_type = if let Some(recipient) = age_recipient {
            let encryptor =
                age::Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient))
                    .map_err(|_| Error::malformed("age recipient"))?;
            let mut ciphertext = Vec::new();
            let mut writer = encryptor
                .wrap_output(&mut ciphertext)
                .map_err(|_| Error::malformed("age encryption"))?;
            writer
                .write_all(&bytes)
                .map_err(|_| Error::malformed("age encryption"))?;
            writer
                .finish()
                .map_err(|_| Error::malformed("age encryption"))?;
            bytes = Zeroizing::new(ciphertext);
            ENCRYPTED
        } else {
            cloudevents::CONTENT_TYPE
        };
        let id = input.id.clone();
        Self::freeze(
            input.id,
            bytes,
            PayloadKind::Egress,
            content_type,
            Some(input.message),
            Some(input.ledger),
            settings,
        )
        .map_err(|error| error.with_skip(id, Some(input.message)))
    }
    #[allow(clippy::too_many_arguments)]
    fn freeze(
        id: EventId,
        bytes: Zeroizing<Vec<u8>>,
        kind: PayloadKind,
        content_type: &'static str,
        message: Option<MessageRef>,
        ledger: Option<LedgerId>,
        settings: &rtk_types::OperationalDefaults,
    ) -> Result<Self> {
        let (max, param) = match kind {
            PayloadKind::Ping => (settings.ping_max_size, Param::PingMaxSize),
            PayloadKind::Egress => (settings.egress_event_max_size, Param::EgressEventMaxSize),
        };
        if bytes.len() as u64 > max {
            return Err(Error::bound(param));
        }
        let digest = rtk_crypto::sha256(&bytes);
        Ok(Self {
            id,
            bytes,
            digest,
            kind,
            content_type,
            message,
            ledger,
        })
    }
    /// Private outbox record; persist before the first independent attempt acknowledgment.
    pub fn snapshot(&self) -> Result<Zeroizing<Vec<u8>>> {
        let record = StoredEvent {
            id: self.id.clone(),
            bytes: self.bytes.to_vec(),
            kind: self.kind,
            encrypted: self.content_type != cloudevents::CONTENT_TYPE,
            message: self.message,
            ledger: self.ledger,
        };
        Ok(Zeroizing::new(
            rtk_codec::to_vec(&record).map_err(|_| Error::malformed("event outbox encoding"))?,
        ))
    }
    /// Restore exact bytes using the authenticated digest from the saved journal/ledger. Age
    /// encryption is never rerun during restore, so retries keep the original ciphertext too.
    pub fn restore(snapshot: &[u8], expected_digest: [u8; 32]) -> Result<Self> {
        Self::restore_with_defaults(snapshot, expected_digest, &Default::default())
    }
    /// Restore under the same deployment cap without regenerating signed or encrypted bytes.
    pub fn restore_with_defaults(
        snapshot: &[u8],
        expected_digest: [u8; 32],
        settings: &rtk_types::OperationalDefaults,
    ) -> Result<Self> {
        settings
            .validate()
            .map_err(|o| Error::new(o, "operational settings"))?;
        let mut record: StoredEvent = rtk_codec::from_slice_with_limits(
            snapshot,
            rtk_codec::Limits {
                max_size: usize::try_from(
                    settings.egress_event_max_size.max(settings.ping_max_size),
                )
                .map_err(|_| Error::bound(Param::EgressEventMaxSize))?
                .saturating_add(16 * 1024),
                max_depth: 16,
                max_seq_len: 1024,
            },
        )
        .map_err(|_| Error::malformed("event outbox record"))?;
        if rtk_crypto::sha256(&record.bytes) != expected_digest {
            return Err(Error::new(
                rtk_types::Outcome::HeaderMismatch,
                "stored payload digest",
            ));
        }
        if (record.kind == PayloadKind::Egress)
            != (record.message.is_some() && record.ledger.is_some())
            || (record.kind == PayloadKind::Ping
                && (record.message.is_some() || record.ledger.is_some() || record.encrypted))
        {
            return Err(Error::malformed("stored event mechanism"));
        }
        Self::freeze(
            record.id.clone(),
            Zeroizing::new(std::mem::take(&mut record.bytes)),
            record.kind,
            if record.encrypted {
                ENCRYPTED
            } else {
                cloudevents::CONTENT_TYPE
            },
            record.message,
            record.ledger,
            settings,
        )
    }
    pub fn id(&self) -> &EventId {
        &self.id
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn content_type(&self) -> &'static str {
        self.content_type
    }
    pub fn kind(&self) -> PayloadKind {
        self.kind
    }
    pub fn message(&self) -> Option<MessageRef> {
        self.message
    }
    pub fn ledger(&self) -> Option<LedgerId> {
        self.ledger
    }
}
/// One pending ping per registration. Coalescing stops once it is frozen/journaled; events
/// arriving during retries remain in this separate bounded pending map for the next ping.
pub struct PingCoalescer {
    pending: std::collections::BTreeMap<RegistrationId, (PingData, bool)>,
    capacity: usize,
}
impl PingCoalescer {
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 {
            return Err(Error::malformed("ping queue capacity"));
        }
        Ok(Self {
            pending: Default::default(),
            capacity,
        })
    }
    pub fn push(
        &mut self,
        sink: RegistrationId,
        mut data: PingData,
        burn_classed: bool,
    ) -> Result<()> {
        if data.subscription.len() + data.space.len() + data.kind.as_ref().map_or(0, String::len)
            > defaults::PING_MAX_SIZE as usize
        {
            return Err(Error::bound(Param::PingMaxSize));
        }
        if let Some((old, was_burn)) = self.pending.get(&sink) {
            if old.subscription != data.subscription || old.space != data.space {
                return Err(Error::policy("ping scope mismatch"));
            }
            data.cursor = match (old.cursor, data.cursor) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            let burn = burn_classed || *was_burn;
            if burn {
                data.cursor = None;
                data.kind = None;
            }
            self.pending.insert(sink, (data, burn));
        } else {
            if self.pending.len() >= self.capacity {
                return Err(Error::overloaded("ping queue full"));
            }
            if burn_classed {
                data.cursor = None;
                data.kind = None;
            }
            self.pending.insert(sink, (data, burn_classed));
        }
        Ok(())
    }
    pub fn take(
        &mut self,
        sink: RegistrationId,
        id: EventId,
        source: &str,
        now: Timestamp,
    ) -> Result<Option<FrozenEvent>> {
        let Some((data, burn)) = self.pending.remove(&sink) else {
            return Ok(None);
        };
        let event = FrozenEvent::ping(id, source, now, data, burn)?;
        Ok(Some(event))
    }
}

#[derive(Serialize, Deserialize)]
struct StoredEvent {
    id: EventId,
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
    kind: PayloadKind,
    encrypted: bool,
    message: Option<MessageRef>,
    ledger: Option<LedgerId>,
}
impl Drop for StoredEvent {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}
