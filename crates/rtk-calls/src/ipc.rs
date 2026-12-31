//! Authenticated daemon/control protocol. Key frames have an explicit zeroizing
//! encoding instead of implementing Serialize for secret material. Only the daemon
//! may originate these commands; endpoints do not supply the state of a call.
#[cfg(feature = "test-support")]
use crate::media::Voice;
use crate::{
    Error,
    audio::{MAX_PLAYBACK_FRAMES, PcmFrame, ReceivedAudio},
    keys::EpochKeys,
    machine::{RelayedCall, SpeakingMode},
};
use rtk_types::{DeviceId, Outcome};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::SocketAddr};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
pub enum Control {
    StartMedia {
        bind: SocketAddr,
        forwarder: SocketAddr,
        cap: usize,
        mode: SpeakingMode,
    },
    AcceptAnswer {
        sdp: String,
    },
    #[cfg(feature = "test-support")]
    SetVoice(Voice),
    SetMuted(bool),
    MuteSources(std::collections::BTreeSet<DeviceId>),
    /// Media process only: write the decoded plaintext of every stream, this endpoint's own
    /// included, into a new private directory. The daemon sends this only after the
    /// declared, ledgered and announced recording (§6.14); the forwarder always refuses it.
    StartRecording {
        directory: std::path::PathBuf,
    },
    RecordingStatus,
    /// Drain the bounded playback queue. Each frame identifies its sender and RTP time.
    ReadAudio,
    ReadVideo,
    /// Forwarder only: bind the UDP socket so its address can be announced with the call
    /// before the call's identity (which `StartForwarder` needs) exists. A forwarder that
    /// somebody else runs binds where its operator says and leaves `bind` aside.
    BindForwarder {
        bind: SocketAddr,
    },
    StartForwarder {
        bind: SocketAddr,
        call: RelayedCall,
    },
    Join {
        call: RelayedCall,
        device: DeviceId,
        offer: String,
    },
    SyncCall(RelayedCall),
    Stats,
    Stop,
}
/// Deliberately no Debug or Serialize: one variant contains a media root key.
pub enum Command {
    Control(Control),
    InstallEpoch(EpochKeys),
    /// Production capture input; PCM only, so codec parsing stays in the media process.
    Audio(PcmFrame),
    Video(Zeroizing<Vec<u8>>),
}

impl Command {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut bytes = Zeroizing::new(Vec::new());
        match self {
            Self::Control(command) => {
                bytes.push(0);
                bytes.extend(rtk_codec::to_vec(command).map_err(|_| Error::Malformed)?);
            }
            Self::InstallEpoch(keys) => {
                bytes.push(1);
                bytes.extend_from_slice(&keys.encode_handoff()?);
            }
            Self::Video(pixels) => {
                if !pixels.is_empty() && pixels.len() != crate::video::I420_BYTES {
                    return Err(Error::Malformed);
                }
                bytes.push(3);
                bytes.extend_from_slice(pixels);
            }
            Self::Audio(frame) => {
                bytes.push(2);
                let encoded =
                    Zeroizing::new(rtk_codec::to_vec(frame).map_err(|_| Error::Malformed)?);
                bytes.extend_from_slice(&encoded);
            }
        }
        if bytes.len() > rtk_ipc::MAX_FRAME_SIZE {
            return Err(Error::Malformed);
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > rtk_ipc::MAX_FRAME_SIZE {
            return Err(Error::Malformed);
        }
        match bytes.split_first() {
            Some((0, bytes)) => Ok(Self::Control(
                rtk_codec::from_slice_with_limits(bytes, limits()).map_err(|_| Error::Malformed)?,
            )),
            Some((1, bytes)) => Ok(Self::InstallEpoch(EpochKeys::decode_handoff(bytes)?)),
            Some((3, bytes)) if bytes.is_empty() || bytes.len() == crate::video::I420_BYTES => {
                Ok(Self::Video(Zeroizing::new(bytes.to_vec())))
            }
            Some((2, bytes)) => Ok(Self::Audio(
                rtk_codec::from_slice_with_limits(bytes, limits()).map_err(|_| Error::Malformed)?,
            )),
            _ => Err(Error::Malformed),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    pub connected: bool,
    pub received: BTreeMap<DeviceId, u64>,
    pub rejected: u64,
    pub forwarded: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Response {
    Ready {
        local: SocketAddr,
        offer: Option<String>,
    },
    Answer(String),
    Stats(Stats),
    Audio(Vec<ReceivedAudio>),
    Video(Vec<crate::video::Picture>),
    /// Frames written so far; a failed sink is `Refused`, independent of live playback.
    Recording {
        frames: u64,
    },
    Ack,
    Refused {
        outcome: Outcome,
        reason: String,
    },
}
impl Response {
    fn bounded(&self) -> bool {
        match self {
            Self::Audio(frames) => frames.len() <= MAX_PLAYBACK_FRAMES,
            Self::Video(frames) => {
                frames.len() <= crate::video::MAX_BATCH
                    && frames
                        .iter()
                        .all(|frame| frame.pixels.len() == crate::video::I420_BYTES)
            }
            _ => true,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !self.bounded() {
            return Err(Error::Malformed);
        }
        rtk_codec::to_vec(self).map_err(|_| Error::Malformed)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let response: Self =
            rtk_codec::from_slice_with_limits(bytes, limits()).map_err(|_| Error::Malformed)?;
        if !response.bounded() {
            return Err(Error::Malformed);
        }
        Ok(response)
    }
}
fn limits() -> rtk_codec::Limits {
    rtk_codec::Limits {
        max_size: rtk_ipc::MAX_FRAME_SIZE,
        max_depth: 16,
        max_seq_len: u16::MAX as usize,
    }
}

/// No key frame can be sent until rtk-ipc has checked both peer UID and token.
/// On cancellation or I/O failure discard the stream (framing is not resumable).
pub async fn send_command(
    stream: &mut rtk_ipc::AuthenticatedStream,
    command: &Command,
) -> Result<(), Error> {
    stream.send(&command.encode()?).await?;
    Ok(())
}
pub async fn receive_command(stream: &mut rtk_ipc::AuthenticatedStream) -> Result<Command, Error> {
    let bytes = Zeroizing::new(stream.recv().await?);
    Command::decode(&bytes)
}

/// Bootstrap a single child's per-client token over an inherited anonymous pipe.
/// It never appears in argv, environment, a file, stdout or logs. The independently
/// seeded registry is for exactly one child, and always mints token ID 1.
pub struct Bootstrap(Zeroizing<[u8; 32]>);
impl Bootstrap {
    pub fn generate(rng: &mut dyn rtk_crypto::Rng) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0; 32]);
        rng.try_fill_bytes(&mut *bytes)
            .map_err(|_| Error::Transport)?;
        Ok(Self(bytes))
    }
    pub fn read_from(reader: &mut impl std::io::Read) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0; 32]);
        reader.read_exact(&mut *bytes)?;
        Ok(Self(bytes))
    }
    pub fn write_to(&self, writer: &mut impl std::io::Write) -> Result<(), Error> {
        writer.write_all(&*self.0)?;
        writer.flush()?;
        Ok(())
    }
    pub fn registry(&self) -> Result<(rtk_ipc::TokenRegistry, rtk_ipc::ClientToken), Error> {
        let registry = rtk_ipc::TokenRegistry::new();
        let token = registry.mint(&mut rtk_crypto::SeededRng::from_seed(*self.0))?;
        Ok((registry, token))
    }
}
