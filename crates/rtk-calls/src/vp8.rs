//! VP8 workers of rtk-calls-media (§6.14, B4). Only local raw planes and
//! single, authenticated VP8 frames cross these anonymous pipes. No SDP,
//! inherited control channel, caller-selected path, container or media key.
use crate::{
    Error,
    media::Endpoint,
    video::{Coded, I420_BYTES, MAX_BATCH, MAX_CODED, Picture, Quality},
};
use rtk_types::DeviceId;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{ChildStdin, ChildStdout, Command},
    runtime::Handle,
    sync::mpsc,
    task::JoinHandle,
};
use zeroize::Zeroizing;

const MAX_DECODERS: usize = 8;
const IDLE: Duration = Duration::from_secs(3);
type Frame = (u64, Zeroizing<Vec<u8>>);

/// Look only in installation locations, never the current directory or PATH.
fn program() -> Result<PathBuf, Error> {
    let sibling =
        std::env::current_exe()?.with_file_name(format!("ffmpeg{}", std::env::consts::EXE_SUFFIX));
    if sibling.is_file() {
        return Ok(sibling);
    }
    #[cfg(unix)]
    for path in [
        "/usr/bin/ffmpeg",
        "/usr/local/bin/ffmpeg",
        "/opt/homebrew/bin/ffmpeg",
    ] {
        if std::path::Path::new(path).is_file() {
            return Ok(path.into());
        }
    }
    rtk_env::log::note!(
        Refused,
        rtk_env::log::Step::Media,
        "FFmpeg missing from video codec installation locations",
        installed = false
    );
    Err(Error::VideoCodec)
}

#[derive(Clone, Copy)]
enum Job {
    Encode(Quality),
    Decode(Quality),
}
struct Worker {
    input: mpsc::Sender<Frame>,
    output: mpsc::Receiver<Frame>,
    task: JoinHandle<()>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Worker {
    fn new(runtime: &Handle, job: Job) -> Result<Self, Error> {
        let exe = program()?;
        let (input, mut receive) =
            mpsc::channel::<Frame>(if matches!(job, Job::Decode(_)) { 3 } else { 1 });
        let (send, output) = mpsc::channel::<Frame>(1);
        let task = runtime.spawn(async move {
            let result = async {
                let mut cmd = Command::new(exe);
                cmd.env_clear()
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true);
                #[cfg(windows)]
                if let Some(root) = std::env::var_os("SystemRoot") {
                    cmd.env("SystemRoot", root);
                }
                cmd.args([
                    "-nostdin",
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-xerror",
                    "-filter_threads",
                    "1",
                    "-max_alloc",
                    "16777216",
                    "-protocol_whitelist",
                    "pipe",
                    "-threads",
                    "1",
                    "-nofind_stream_info",
                ]);
                match job {
                    Job::Encode(q) => {
                        let (w, h) = q.dimensions();
                        let rate = q.bps().to_string();
                        cmd.args([
                            "-f",
                            "rawvideo",
                            "-pixel_format",
                            "yuv420p",
                            "-video_size",
                            "640x360",
                            "-framerate",
                            &q.fps().to_string(),
                            "-i",
                            "pipe:0",
                            "-vf",
                            &format!("scale={w}:{h}"),
                            "-c:v",
                            "libvpx",
                            "-threads",
                            "2",
                            "-deadline",
                            "realtime",
                            "-cpu-used",
                            "8",
                            "-lag-in-frames",
                            "0",
                            "-auto-alt-ref",
                            "0",
                            "-g",
                            &q.fps().to_string(),
                            "-b:v",
                            &rate,
                            "-minrate",
                            &rate,
                            "-maxrate",
                            &rate,
                            "-bufsize",
                            &(q.bps() / 2).to_string(),
                            "-max-intra-rate",
                            "400",
                            "-f",
                            "ivf",
                        ]);
                    }
                    Job::Decode(_) => {
                        cmd.args([
                            "-max_pixels",
                            "245760",
                            "-err_detect",
                            "explode",
                            "-f",
                            "ivf",
                            "-c:v",
                            "vp8",
                            "-i",
                            "pipe:0",
                            "-vf",
                            "scale=640:360",
                            "-pix_fmt",
                            "yuv420p",
                            "-c:v",
                            "rawvideo",
                            "-threads",
                            "1",
                            "-f",
                            "rawvideo",
                        ]);
                    }
                }
                cmd.args(["-fps_mode", "passthrough", "-flush_packets", "1", "pipe:1"]);
                let mut child = cmd.spawn()?;
                let mut stdin = child.stdin.take().ok_or(Error::VideoCodec)?;
                let mut stdout = child.stdout.take().ok_or(Error::VideoCodec)?;
                let mut index = 0;
                while let Some((timestamp, bytes)) = receive.recv().await {
                    // A truncated or stalling codec retires its own pipes and
                    // process. Never resume a partially transferred frame.
                    let result = tokio::time::timeout(
                        Duration::from_secs(1),
                        exchange(job, index, &mut stdin, &mut stdout, &bytes),
                    )
                    .await
                    .map_err(|_| Error::VideoCodec)??;
                    index += 1;
                    if send.send((timestamp, result)).await.is_err() {
                        break;
                    }
                }
                Ok::<_, Error>(())
            }
            .await;
            if result.is_err() {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Media,
                    "video codec worker stopped",
                    encoder = matches!(job, Job::Encode(_))
                );
            }
        });
        Ok(Self {
            input,
            output,
            task,
        })
    }
}

/// Construct container lengths and clocks locally. A remote sender supplies
/// neither an IVF header nor a stream of packets for a demuxer to discover.
async fn exchange(
    job: Job,
    index: u64,
    input: &mut ChildStdin,
    output: &mut ChildStdout,
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    match job {
        Job::Encode(_) => {
            input.write_all(bytes).await?;
            if index == 0 {
                let mut header = [0; 32];
                output.read_exact(&mut header).await?;
                if &header[..4] != b"DKIF" || &header[8..12] != b"VP80" {
                    return Err(Error::VideoCodec);
                }
            }
            let size = output.read_u32_le().await? as usize;
            let _pts = output.read_u64_le().await?;
            if !(1..=MAX_CODED).contains(&size) {
                return Err(Error::VideoCodec);
            }
            let mut data = Zeroizing::new(vec![0; size]);
            output.read_exact(&mut data).await?;
            Ok(data)
        }
        Job::Decode(q) => {
            if index == 0 {
                let (width, height) = q.dimensions();
                let mut header = [0; 32];
                header[..12].copy_from_slice(b"DKIF\0\0\x20\0VP80");
                header[12..14].copy_from_slice(&width.to_le_bytes());
                header[14..16].copy_from_slice(&height.to_le_bytes());
                header[16..20].copy_from_slice(&q.fps().to_le_bytes());
                header[20] = 1;
                input.write_all(&header).await?;
            }
            input.write_u32_le(bytes.len() as u32).await?;
            input.write_u64_le(index).await?;
            input.write_all(bytes).await?;
            let mut pixels = Zeroizing::new(vec![0; I420_BYTES]);
            output.read_exact(&mut pixels).await?;
            Ok(pixels)
        }
    }
}

/// RFC 6386 §9.1. Only visible frames. Only a key can set dimensions.
/// Reject scaling bits and unexpected sizes before starting a decoder.
fn keyframe(data: &[u8]) -> Result<Option<Quality>, Error> {
    if !(3..=MAX_CODED).contains(&data.len()) || data[0] & 0x18 != 0x10 {
        return Err(Error::Malformed);
    }
    if data[0] & 1 != 0 {
        return Ok(None);
    }
    if data.len() < 10 || data[3..6] != [0x9d, 1, 0x2a] {
        return Err(Error::Malformed);
    }
    let size = (
        u16::from_le_bytes([data[6], data[7]]),
        u16::from_le_bytes([data[8], data[9]]),
    );
    [Quality::High, Quality::Medium, Quality::Low]
        .into_iter()
        .find(|q| q.dimensions() == size)
        .map(Some)
        .ok_or(Error::Malformed)
}

struct Decoder {
    worker: Option<Worker>,
    quality: Quality,
    last: Instant,
    sequence: u32,
    started: Option<Instant>,
    // Permit short arrival bursts without letting a sender keep a decoder
    // busy at more than 30 frames/s.
    window: Instant,
    attempts: u8,
}
struct Encoder {
    worker: Worker,
    quality: Quality,
    next: Instant,
}
pub(crate) struct Codecs {
    runtime: Handle,
    encoder: Option<Encoder>,
    capture: Option<Zeroizing<Vec<u8>>>,
    decoders: BTreeMap<DeviceId, Decoder>,
    ready: VecDeque<Picture>,
}
impl Codecs {
    pub fn new(runtime: Handle) -> Self {
        Self {
            runtime,
            encoder: None,
            capture: None,
            decoders: BTreeMap::new(),
            ready: VecDeque::new(),
        }
    }
    pub fn stop(&mut self) {
        self.encoder = None;
        self.capture = None;
    }
    pub fn reset(&mut self) {
        self.stop();
        self.decoders.clear();
        self.ready.clear();
    }
    pub fn discard(&mut self, muted: &BTreeSet<DeviceId>) {
        self.decoders.retain(|id, _| !muted.contains(id));
        self.ready.retain(|p| !muted.contains(&p.sender));
    }
    pub fn capture(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<(), Error> {
        if !endpoint.video_enabled() {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Media,
                "video capture requires a live video stream",
                closed = endpoint.is_closed()
            );
            return Err(Error::VideoUnavailable);
        }
        if bytes.is_empty() {
            self.stop();
            endpoint.stop_video();
            return Ok(());
        }
        if bytes.len() != I420_BYTES {
            return Err(Error::Malformed);
        }
        if endpoint.muted() || endpoint.video_quality() == Quality::Paused {
            return Ok(());
        }
        if self
            .encoder
            .as_ref()
            .is_some_and(|e| e.worker.input.is_closed())
        {
            self.stop();
            return Err(Error::VideoCodec);
        }
        if self.encoder.is_none() {
            self.start(endpoint.video_quality(), now)?;
        }
        // Live input is a mailbox, not a queue of old camera images.
        self.capture = Some(bytes);
        Ok(())
    }
    fn start(&mut self, quality: Quality, now: Instant) -> Result<(), Error> {
        self.encoder = Some(Encoder {
            worker: Worker::new(&self.runtime, Job::Encode(quality))?,
            quality,
            next: now,
        });
        Ok(())
    }
    pub fn tick(&mut self, endpoint: &mut Endpoint, now: Instant) {
        self.decoders
            .retain(|_, d| now.duration_since(d.last) < IDLE);
        self.ready
            .retain(|picture| self.decoders.contains_key(&picture.sender));
        for (&sender, decoder) in &mut self.decoders {
            if let Some(worker) = decoder.worker.as_mut()
                && let Ok((timestamp, mut pixels)) = worker.output.try_recv()
            {
                self.ready.retain(|p| p.sender != sender);
                if self.ready.len() == MAX_DECODERS {
                    self.ready.pop_front();
                }
                self.ready.push_back(Picture {
                    sender,
                    timestamp,
                    pixels: std::mem::take(&mut *pixels),
                });
            }
        }
        let quality = endpoint.video_quality();
        if quality == Quality::Paused || endpoint.muted() {
            self.stop();
            return;
        }
        if self
            .encoder
            .as_ref()
            .is_some_and(|e| e.quality != quality || now.saturating_duration_since(e.next) > IDLE)
        {
            self.encoder = None;
            if self.capture.is_some() && self.start(quality, now).is_err() {
                self.stop();
            }
        }
        if !endpoint.video_ready() {
            return;
        }
        let Some(encoder) = &mut self.encoder else {
            return;
        };
        if let Ok((_, bytes)) = encoder.worker.output.try_recv()
            && endpoint.queue_video(&bytes).is_err()
        {
            self.stop();
            return;
        }
        let interval = Duration::from_micros(1_000_000 / u64::from(quality.fps()));
        if now >= encoder.next
            && let Some(pixels) = self.capture.take()
        {
            if let Err(e) = encoder.worker.input.try_send((0, pixels)) {
                self.capture = Some(e.into_inner().1);
            } else {
                // Absorb ordinary scheduler jitter, skip missed camera slots.
                encoder.next = (encoder.next + interval).max(now + interval / 2);
            }
        }
    }
    pub fn receive(&mut self, now: Instant, frame: Coded) {
        let id = frame.sender;
        let Ok(key) = keyframe(&frame.bytes) else {
            if let Some(d) = self.decoders.get_mut(&id) {
                d.worker = None;
            }
            return;
        };
        if !self.decoders.contains_key(&id) {
            let Some(quality) = key else { return };
            if self.decoders.len() >= MAX_DECODERS {
                return;
            }
            self.decoders.insert(
                id,
                Decoder {
                    worker: None,
                    quality,
                    last: now,
                    sequence: 0,
                    started: None,
                    window: now,
                    attempts: 0,
                },
            );
        }
        let Some(d) = self.decoders.get_mut(&id) else {
            return;
        };
        if now.duration_since(d.window) >= Duration::from_secs(1) {
            d.window = now;
            d.attempts = 0;
        }
        if d.attempts >= 30 {
            d.worker = None;
            return;
        }
        d.attempts += 1;
        if frame.sequence != d.sequence.wrapping_add(1) || key.is_some_and(|q| q != d.quality) {
            d.worker = None;
        }
        if d.worker.is_none() {
            let Some(q) = key else { return };
            if d.started
                .is_some_and(|at| now.duration_since(at) < Duration::from_millis(500))
            {
                return;
            }
            d.started = Some(now);
            d.quality = q;
            d.worker = Worker::new(&self.runtime, Job::Decode(q)).ok();
        }
        d.sequence = frame.sequence;
        d.last = now;
        if let Some(worker) = &d.worker
            && worker
                .input
                .try_send((frame.timestamp, frame.bytes))
                .is_err()
        {
            // Never decode a dependent frame after dropping one.
            d.worker = None;
        }
    }
    pub fn read(&mut self) -> Result<Vec<Picture>, Error> {
        if self.decoders.is_empty() || self.decoders.values().all(|d| d.worker.is_none()) {
            program()?;
        }
        Ok(self
            .ready
            .drain(..self.ready.len().min(MAX_BATCH))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn keyframes_cannot_grow_the_decoder(width in any::<u16>(),height in any::<u16>(), bytes in prop::collection::vec(any::<u8>(),0..256)) {
            let _=keyframe(&bytes);
            let mut key=vec![16,0,0,0x9d,1,0x2a];
            key.extend_from_slice(&width.to_le_bytes());
            key.extend_from_slice(&height.to_le_bytes());
            prop_assert_eq!(keyframe(&key).is_ok(),matches!((width,height),(640,360)|(480,270)|(320,180)));
        }
    }
}
