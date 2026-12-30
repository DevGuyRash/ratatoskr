//! Telephone calls into a space's call (PRD §6.14, §17.6 "Phone: voice", §25 E3): what the
//! provider reports, the audio stream it opens to the bridge, and what the bridge does to a call.
//!
//! Telnyx is the reference provider. It signs both what it posts and the connection that carries
//! a call's audio with its Ed25519 key, so no shared secret is needed to judge either.
//! <https://developers.telnyx.com/docs/voice/programmable-voice/media-streaming>
use crate::bridge::Bridge;
use crate::error::mapped;
use crate::mirror::fresh_request;
use crate::outbound::{Delivery, Phone, PlatformTransport};
use crate::registration::Registration;
use crate::store::key;
use crate::{Error, Result};
use rtk_sdk::EffectOutcome;
use rtk_types::{MessageRef, Outcome, PrincipalId, RegistrationId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub mod audio;

/// The longest frame the provider's stream carries: 30 seconds of audio would be longer, but it
/// sends one packet's worth at a time.
pub const MAX_FRAME: usize = 64 * 1024;

/// A telephone call somebody placed to the bridge's number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incoming {
    /// The provider's name for this leg of the call.
    pub leg: String,
    /// Who it says is calling. Any telephone can claim any number: this decides whom to call
    /// back, never whom the bridge is talking to.
    pub from: String,
    pub to: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Incoming(Incoming),
    /// Somebody picked up a telephone the bridge rang.
    Answered {
        leg: String,
    },
    /// The leg is over, whoever ended it.
    Ended {
        leg: String,
    },
    /// Something the bridge had said on the leg is over. `whole` unless it was cut short.
    Spoken {
        leg: String,
        whole: bool,
    },
    /// Authentic, and nothing the bridge acts on.
    Other,
}

/// Authenticate one of the provider's posts. Returns its event ID beside what it says.
pub async fn event(
    registration: &rtk_webhooks::ingest::IngestRegistration,
    headers: &http::HeaderMap,
    body: zeroize::Zeroizing<Vec<u8>>,
    now: Timestamp,
    pool: &rtk_crypto::ComputePool,
) -> Result<(String, Event)> {
    let verified = registration
        .verify(
            headers,
            body.clone(),
            now,
            &rtk_webhooks::signing::NoMac,
            pool,
        )
        .await
        .map_err(mapped)?;
    let json: serde_json::Value = serde_json::from_slice(&body).map_err(crate::error::malformed)?;
    let text = |path: &str| json.pointer(path).and_then(serde_json::Value::as_str);
    let field = |path: &str| -> Result<String> {
        let value = text(path).ok_or(Error(Outcome::Malformed))?;
        crate::store::check_id(value)?;
        Ok(value.into())
    };
    let event = match text("/data/event_type") {
        Some("call.initiated") if text("/data/payload/direction") == Some("incoming") => {
            Event::Incoming(Incoming {
                leg: field("/data/payload/call_control_id")?,
                from: field("/data/payload/from")?,
                to: field("/data/payload/to")?,
            })
        }
        Some("call.answered") if text("/data/payload/direction") != Some("incoming") => {
            Event::Answered {
                leg: field("/data/payload/call_control_id")?,
            }
        }
        Some("call.hangup") => Event::Ended {
            leg: field("/data/payload/call_control_id")?,
        },
        Some("call.speak.ended") => Event::Spoken {
            leg: field("/data/payload/call_control_id")?,
            whole: text("/data/payload/status").is_none_or(|status| status == "completed"),
        },
        _ => Event::Other,
    };
    Ok((verified.payload().event_id.clone(), event))
}

/// After signature verification, accept only this account’s voice callback.
/// Before returning a call, custody independently checks the leg is still live.
pub fn twilio_event(form: &str, account: &str) -> Result<(String, Event)> {
    let mut fields = std::collections::BTreeMap::new();
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        if fields.insert(key, value).is_some() || fields.len() > 128 {
            return Err(Outcome::Malformed.into());
        }
    }
    let get = |field: &str| -> Result<String> {
        let value = fields.get(field).ok_or(Error(Outcome::Malformed))?;
        crate::store::check_id(value)?;
        Ok(value.to_string())
    };
    if get("AccountSid")? != account {
        return Err(Outcome::TargetMismatch.into());
    }
    let leg = get("CallSid")?;
    let status = get("CallStatus")?;
    let id = format!("{leg}/{status}");
    let event = match status.as_str() {
        "ringing" if get("Direction")? == "inbound" => Event::Incoming(Incoming {
            leg,
            from: get("From")?,
            to: get("To")?,
        }),
        "completed" | "failed" | "busy" | "canceled" | "no-answer" => Event::Ended { leg },
        _ => Event::Other,
    };
    Ok((id, event))
}

/// Whether the provider itself opened the connection to `url`: it signs the exact address it was
/// given, with the time.
pub fn authentic_stream(
    key: &[u8; 32],
    headers: &http::HeaderMap,
    url: &str,
    now: Timestamp,
) -> Result<()> {
    use rtk_webhooks::signing::{fresh_for, header, parse_timestamp};
    let timestamp = header(headers, "telnyx-timestamp").map_err(mapped)?;
    let signature = data_encoding::BASE64
        .decode(
            header(headers, "telnyx-signature-ed25519")
                .map_err(mapped)?
                .as_bytes(),
        )
        .ok()
        .and_then(|bytes| ed25519_dalek::Signature::from_slice(&bytes).ok())
        .ok_or(Error(Outcome::SignatureInvalid))?;
    let fresh = fresh_for(
        parse_timestamp(timestamp).map_err(mapped)?,
        now,
        rtk_types::defaults::SIGNATURE_FRESHNESS,
    );
    let authentic = ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| {
        key.verify_strict(format!("{timestamp}|{url}").as_bytes(), &signature)
            .is_ok()
    });
    if fresh && authentic {
        Ok(())
    } else {
        Err(Outcome::SignatureInvalid.into())
    }
}

/// One message of the provider's stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// The stream carries this leg's audio.
    Started {
        leg: String,
    },
    /// Mu-law audio at 8 kHz, and its place among the others: frames can arrive out of order.
    Audio {
        chunk: u64,
        payload: Vec<u8>,
    },
    /// The person pressed a key.
    Key(char),
    Stopped,
    Other,
}
impl Frame {
    /// Twilio sends one start per socket. Bind every frame to it before
    /// accepting audio, key presses or a stop.
    pub fn twilio(text: &str, sid: &mut Option<String>) -> Result<Self> {
        if text.len() > MAX_FRAME {
            return Err(Outcome::Malformed.into());
        }
        let body: serde_json::Value =
            serde_json::from_str(text).map_err(crate::error::malformed)?;
        if body["event"] == "connected" {
            return Ok(Self::Other);
        }
        let stream = body["streamSid"]
            .as_str()
            .ok_or(Error(Outcome::Malformed))?;
        crate::store::check_id(stream)?;
        if body["event"] == "start" {
            let start = &body["start"];
            let format = &start["mediaFormat"];
            if sid.is_some()
                || start["streamSid"] != stream
                || format["encoding"] != "audio/x-mulaw"
                || format["sampleRate"] != audio::PHONE_RATE
                || format["channels"] != 1
            {
                return Err(Outcome::Malformed.into());
            }
            let leg = start["callSid"].as_str().ok_or(Error(Outcome::Malformed))?;
            crate::store::check_id(leg)?;
            *sid = Some(stream.to_owned());
            return Ok(Self::Started {
                leg: leg.to_owned(),
            });
        }
        if sid.as_deref() != Some(stream) {
            return Err(Outcome::TargetMismatch.into());
        }
        Self::parse(text)
    }

    pub fn twilio_play(sid: &str, payload: &[u8]) -> String {
        serde_json::json!({"event":"media","streamSid":sid,"media":{"payload":data_encoding::BASE64.encode(payload)}}).to_string()
    }

    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_FRAME {
            return Err(Outcome::Malformed.into());
        }
        let json: serde_json::Value =
            serde_json::from_str(text).map_err(crate::error::malformed)?;
        let field = |path: &str| {
            json.pointer(path)
                .and_then(serde_json::Value::as_str)
                .ok_or(Error(Outcome::Malformed))
        };
        Ok(match field("/event")? {
            "start" => {
                let format = "/start/media_format";
                let rate = json.pointer(&format!("{format}/sample_rate"));
                if field(&format!("{format}/encoding"))? != "PCMU"
                    || rate.and_then(serde_json::Value::as_u64)
                        != Some(u64::from(audio::PHONE_RATE))
                {
                    return Err(Outcome::CapabilityAbsent.into());
                }
                let leg = field("/start/call_control_id")?;
                crate::store::check_id(leg)?;
                Self::Started { leg: leg.into() }
            }
            // Only the person's own voice was asked for.
            "media"
                if json
                    .pointer("/media/track")
                    .is_some_and(|track| track != "inbound") =>
            {
                Self::Other
            }
            "media" => {
                let chunk = json
                    .pointer("/media/chunk")
                    .and_then(|chunk| match chunk {
                        serde_json::Value::String(text) => text.parse().ok(),
                        chunk => chunk.as_u64(),
                    })
                    .ok_or(Error(Outcome::Malformed))?;
                let payload = data_encoding::BASE64
                    .decode(field("/media/payload")?.as_bytes())
                    .map_err(crate::error::malformed)?;
                Self::Audio { chunk, payload }
            }
            "dtmf" => {
                let mut digit = field("/dtmf/digit")?.chars();
                match (digit.next(), digit.next()) {
                    (Some(digit), None) => Self::Key(digit),
                    _ => return Err(Outcome::Malformed.into()),
                }
            }
            "stop" => Self::Stopped,
            _ => Self::Other,
        })
    }
    /// What plays `payload`, mu-law audio at 8 kHz, to the person.
    pub fn play(payload: &[u8]) -> String {
        serde_json::json!({
            "event": "media",
            "media": {"payload": data_encoding::BASE64.encode(payload)},
        })
        .to_string()
    }
}

/// The leg a bridge last placed, on record until the provider has been told to end it: a bridge that
/// comes back hangs up what it left behind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placed {
    pub registration: RegistrationId,
    /// The announcement of the call it was placed for.
    pub about: MessageRef,
    /// Unknown until the provider names it.
    pub leg: Option<String>,
}

/// What became of something the bridge did to a telephone call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Done {
    /// The provider took it. Ringing names the new leg.
    Taken { leg: Option<String> },
    /// The provider has no such call any more.
    Over,
    /// It was refused, here or by the provider, so nothing happened.
    Refused,
    /// The answer was lost. A call that may be ringing is not placed again.
    Unknown,
}

/// Put on record that somebody answered `leg`, where the answer to the ringing was lost and the
/// record does not name it yet. The provider is told that its report was taken only after this: it
/// does not repeat it, and nothing else would tell a bridge that comes back what to hang up.
pub async fn answered(store: &crate::store::BridgeStore, leg: &str) -> Result<()> {
    let placed: Option<Placed> = store.get(key(PLACED, &())?).await?;
    match placed {
        Some(placed) if placed.leg.is_none() => {
            let leg = Some(leg.to_owned());
            store.put(key(PLACED, &())?, Placed { leg, ..placed }).await
        }
        _ => Ok(()),
    }
}
/// Where the leg last placed is on record.
const PLACED: &str = "voice-placed";

impl<T: PlatformTransport> Bridge<T> {
    /// Do `phone` as one journaled external effect of this bridge (PRD §10.6, §7.10). Ringing
    /// records, before the telephone rings, that the call `about` announced leaves the space.
    /// [`Done::Unknown`] covers an outcome the journal could not take, too: whoever asked must not
    /// ask for the same again. An error means that nothing was attempted.
    pub async fn phone(
        &self,
        registration: &Registration,
        about: MessageRef,
        phone: Phone,
    ) -> Result<Done> {
        let rings = matches!(phone, Phone::Ring { .. });
        let now = self.clock.now();
        let delivery = Delivery::phone(registration, about, phone, now)?.carried_in(self.carrier);
        if rings {
            registration.spend(about).await?;
        }
        let request = fresh_request();
        delivery
            .submit(
                &self.endpoint,
                &self.client,
                self.carrier,
                self.principal().await?,
                registration.config().platform,
                request,
                now,
            )
            .await?;
        let outcome = match self.run(registration, &delivery, request).await {
            Ok(outcome) => outcome,
            Err(error) if crate::bridge::transient(&error.0) => return Ok(Done::Unknown),
            Err(error) => return Err(error),
        };
        Ok(match outcome {
            EffectOutcome::Done { response, .. } => Done::Taken {
                leg: serde_json::from_slice::<serde_json::Value>(&response.body)
                    .ok()
                    .and_then(|body| {
                        body.pointer("/data/call_control_id")
                            .or_else(|| body.get("sid"))
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                    }),
            },
            EffectOutcome::DoneWithoutAnswer { .. } | EffectOutcome::Recovered { .. } => {
                Done::Taken { leg: None }
            }
            EffectOutcome::FailedDefinite { response, .. }
                if !rings && crate::outbound::call_over(&response) =>
            {
                Done::Over
            }
            EffectOutcome::FailedDefinite {
                earlier_open: false,
                ..
            } => Done::Refused,
            _ => Done::Unknown,
        })
    }

    pub async fn placed(&self) -> Result<Option<Placed>> {
        self.store.get(key(PLACED, &())?).await
    }
    pub async fn place(&self, placed: Option<Placed>) -> Result<()> {
        let key = key(PLACED, &())?;
        match placed {
            Some(placed) => self.store.put(key, placed).await,
            None => self.store.delete(key).await,
        }
    }

    /// Whose voices may reach the telephone now (PRD §12.9, §17.6 "each author opts in per
    /// platform"): the `speakers` whose fresh consent projection names this attachment, or this
    /// platform with its operator.
    pub async fn heard_by_phone(
        &self,
        registration: &Registration,
        speakers: BTreeSet<PrincipalId>,
    ) -> Result<BTreeSet<PrincipalId>> {
        let config = registration.config();
        self.endpoint
            .phone_speakers(config.space, config.id, speakers)
            .await
            .map_err(mapped)
    }
}
