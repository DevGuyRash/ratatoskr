//! Local audio and media status of a call (PRD §6.14, §25 B4). No media key crosses this API.
use super::{CallView, base64_bytes};
use crate::schema::Via;
use rtk_types::{DeviceId, Generation, MessageRef, Outcome, ProposalId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One to ten 20 ms mono PCM16 capture frames of 960 samples at 48 kHz, one after the other, for this
/// endpoint's media process. A caller that waits for each answer sends more of them at once the
/// longer an answer takes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallAudioInput {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
    #[schemars(length(min = 960, max = 9600))]
    pub samples: Vec<i16>,
}

/// What became of the capture frames: they are heard only while the voice is `sending`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallAudioQueued {
    pub voice: CallVoice,
}

/// Whether what this endpoint captures reaches the call.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum CallVoice {
    Sending,
    /// This device muted itself or was muted: capture is discarded.
    Muted,
    /// Capture is discarded because a message from this member would be held too: the space's
    /// audience grew and nobody confirmed it yet (§4.3), or the space was not verified recently
    /// enough (§7.7).
    Held {
        #[schemars(with = "Via<Outcome>")]
        outcome: Outcome,
        /// The proposal whose confirmation releases it.
        #[schemars(with = "Option<Via<ProposalId>>")]
        proposal: Option<ProposalId>,
    },
    /// This endpoint has no media in the call.
    Absent,
}

/// One decoded 20 ms frame of a remote participant, with its RTP time for mixing.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallAudioFrame {
    #[schemars(with = "Via<DeviceId>")]
    pub sender: DeviceId,
    pub timestamp: u64,
    pub samples: Vec<i16>,
}

/// The bounded playback queue, drained.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallAudioBatch {
    pub frames: Vec<CallAudioFrame>,
}

/// The call plus the state of this endpoint's media.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallMediaView {
    pub call: CallView,
    /// Whether this endpoint's media process has a connection to the forwarder and still hears it.
    pub connected: bool,
    /// Why this endpoint's media, or the forwarder it runs, is not working, when it is not.
    #[schemars(with = "Option<Via<Outcome>>")]
    pub held: Option<Outcome>,
    pub voice: CallVoice,
    /// Joins above this many participants are refused; the speaking mode never changes.
    pub participant_cap: u32,
    /// The generation `call.set_speaking_mode` compares against.
    #[schemars(with = "Via<Generation>")]
    pub speaking_policy_generation: Generation,
    /// Where this endpoint's own recording is written, once it has started.
    pub recording_directory: Option<String>,
    pub recording_frames: u64,
}

/// One 640 by 360 I420 frame (345600 bytes as padded base64) from the camera chosen by the client after consent, or an empty string to stop.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallVideoInput {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub pixels: Vec<u8>,
}

/// One 640 by 360 I420 frame (345600 bytes as padded base64) with a 90 kHz timestamp.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallVideoFrame {
    #[schemars(with = "Via<DeviceId>")]
    pub sender: DeviceId,
    pub timestamp: u64,
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub pixels: Vec<u8>,
}

/// At most two frames per read, keeping the latest picture per sender.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallVideoBatch {
    pub frames: Vec<CallVideoFrame>,
}

/// Drain audio for one named, currently declared hosted speech provider.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallSpeechRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
    pub provider: String,
}
