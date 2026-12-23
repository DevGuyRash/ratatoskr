//! Local audio and media status of a call (PRD §6.14, §25 B4). No media key crosses this API.
use super::CallView;
use crate::schema::Via;
use rtk_types::{DeviceId, Generation, MessageRef, Outcome};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// One 20 ms mono PCM16 capture frame at 48 kHz for this endpoint's media process.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallAudioInput {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
    #[schemars(length(min = 960, max = 960))]
    pub samples: Vec<i16>,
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

/// Call membership plus the state of this endpoint's media.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallMediaView {
    pub call: CallView,
    /// Whether this endpoint's media process holds a connection to the forwarder.
    pub connected: bool,
    /// Why this endpoint's media is not working, when it is not.
    #[schemars(with = "Option<Via<Outcome>>")]
    pub held: Option<Outcome>,
    /// Joins above this many participants are refused; the speaking mode never changes.
    pub participant_cap: u32,
    /// The generation `call.set_speaking_mode` compares against.
    #[schemars(with = "Via<Generation>")]
    pub speaking_policy_generation: Generation,
    /// Devices recording the call. A recording is announced to every participant when it
    /// starts, and names a ledgered plaintext destination.
    #[schemars(with = "Vec<Via<DeviceId>>")]
    pub recorders: Vec<DeviceId>,
    /// Where this endpoint's own recording is written, once it has started.
    pub recording_directory: Option<String>,
    pub recording_frames: u64,
}
