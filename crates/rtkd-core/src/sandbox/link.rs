//! The one connection between a machine's guest and the program that started it (PRD §17.5).
//!
//! The machine has no network. What the guest and its keeper exchange goes over the standard input
//! and output of the command that runs the machine: channel [`GATE`] is the confined program's own
//! input and output, and every further channel is one connection the program made to the gate. A
//! channel carries at most [`WINDOW`] bytes its reader has not taken, so one that is not read holds
//! up no other. Either end treats the other's frames as untrusted.
use crate::{Error, Result};
use rtk_types::Outcome;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, mpsc},
};
use tokio_util::sync::CancellationToken;

pub(super) const GATE: u32 = 0;
const CHUNK: usize = 16 * 1024;
const WINDOW: usize = 256 * 1024;
/// Room for a plan or a bootstrap, the largest frames.
const MAX_FRAME: usize = super::MAX_PLAN + 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// The plan, the guest's report, the bootstrap and how the program ended, as JSON.
    Setup = 0,
    Open = 1,
    Data = 2,
    /// Nothing more comes from this end of the channel.
    End = 3,
    /// The reader took this many bytes.
    Credit = 4,
    /// The channel is over in both directions.
    Reset = 5,
}

pub(super) struct Frame {
    pub kind: Kind,
    pub channel: u32,
    pub payload: Vec<u8>,
}
impl Frame {
    pub fn new(kind: Kind, channel: u32, payload: Vec<u8>) -> Self {
        Self {
            kind,
            channel,
            payload,
        }
    }
    pub fn setup(value: &impl Serialize) -> Result<Self> {
        let payload =
            serde_json::to_vec(value).map_err(|_| Error::malformed("machine setup frame"))?;
        if payload.len() > MAX_FRAME {
            return Err(Error::malformed("machine setup size"));
        }
        Ok(Self::new(Kind::Setup, GATE, payload))
    }
    pub fn read_setup<T: DeserializeOwned>(&self) -> Result<T> {
        if self.kind != Kind::Setup {
            return Err(Error::malformed("machine setup order"));
        }
        serde_json::from_slice(&self.payload).map_err(|_| Error::malformed("machine setup frame"))
    }
}

pub(super) async fn write(output: &mut (impl AsyncWrite + Unpin), frame: &Frame) -> Result<()> {
    let length = u32::try_from(frame.payload.len()).map_err(|_| Error::malformed("frame size"))?;
    let mut header = [0; 9];
    header[0] = frame.kind as u8;
    header[1..5].copy_from_slice(&frame.channel.to_be_bytes());
    header[5..].copy_from_slice(&length.to_be_bytes());
    output.write_all(&header).await?;
    output.write_all(&frame.payload).await?;
    output.flush().await?;
    Ok(())
}

pub(super) async fn read(input: &mut (impl AsyncRead + Unpin)) -> Result<Frame> {
    let kind = match input.read_u8().await? {
        0 => Kind::Setup,
        1 => Kind::Open,
        2 => Kind::Data,
        3 => Kind::End,
        4 => Kind::Credit,
        5 => Kind::Reset,
        _ => return Err(Error::malformed("machine frame")),
    };
    let channel = input.read_u32().await?;
    let length = input.read_u32().await? as usize;
    if length
        > if kind == Kind::Setup {
            MAX_FRAME
        } else {
            CHUNK
        }
    {
        return Err(Error::malformed("machine frame size"));
    }
    let mut payload = vec![0; length];
    input.read_exact(&mut payload).await?;
    Ok(Frame::new(kind, channel, payload))
}

/// This end's side of one channel, as [`Link::dispatch`] feeds it.
struct Channel {
    arrived: mpsc::Sender<Option<Vec<u8>>>,
    waiting: Arc<AtomicUsize>,
    credit: Arc<Semaphore>,
    over: CancellationToken,
}

impl Channel {
    /// Frames without content take nothing from the window, so their number has a limit of its own.
    /// What arrives for a stream that has ended is dropped.
    fn arrive(&self, content: Option<Vec<u8>>) -> Result<()> {
        match self.arrived.try_send(content) {
            Err(mpsc::error::TrySendError::Full(_)) => {
                Err(Error::malformed("machine channel window"))
            }
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => Ok(()),
        }
    }
}

/// What [`Link::carry`] needs of a channel it joins to a stream.
pub(super) struct Attached {
    id: u32,
    arrived: mpsc::Receiver<Option<Vec<u8>>>,
    waiting: Arc<AtomicUsize>,
    credit: Arc<Semaphore>,
    over: CancellationToken,
}

#[derive(Clone)]
pub(super) struct Link {
    out: mpsc::Sender<Frame>,
    channels: Arc<Mutex<HashMap<u32, Channel>>>,
}
impl Link {
    /// The task that writes `output` ends with an error of the output, or when every [`Link`] is
    /// gone.
    pub fn new(
        mut output: impl AsyncWrite + Unpin + Send + 'static,
    ) -> (Self, tokio::task::JoinHandle<Result<()>>) {
        let (out, mut frames) = mpsc::channel::<Frame>(16);
        let writer = tokio::spawn(async move {
            while let Some(frame) = frames.recv().await {
                write(&mut output, &frame).await?;
            }
            output.shutdown().await?;
            Ok(())
        });
        let channels = Arc::default();
        (Self { out, channels }, writer)
    }
    pub async fn send(&self, frame: Frame) -> Result<()> {
        self.out
            .send(frame)
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "the machine's connection has ended"))
    }
    pub fn attach(&self, id: u32) -> Attached {
        // The window in bytes also bounds how many frames it takes, plus the one that ends it.
        let (arrived, receiver) = mpsc::channel(WINDOW + 1);
        let (waiting, over) = (Arc::default(), CancellationToken::new());
        let credit = Arc::new(Semaphore::new(WINDOW));
        self.locked().insert(
            id,
            Channel {
                arrived,
                waiting: Arc::clone(&waiting),
                credit: credit.clone(),
                over: over.clone(),
            },
        );
        Attached {
            id,
            arrived: receiver,
            waiting,
            credit,
            over,
        }
    }
    pub fn open_channels(&self) -> usize {
        self.locked().len()
    }
    fn locked(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Channel>> {
        self.channels.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Give a frame to its channel. One for a channel that has ended is dropped, because the other
    /// end may have sent it before it knew.
    pub fn dispatch(&self, frame: Frame) -> Result<()> {
        let mut channels = self.locked();
        let Some(channel) = channels.get(&frame.channel) else {
            return Ok(());
        };
        match frame.kind {
            Kind::Data => {
                let size = frame.payload.len();
                if channel.waiting.fetch_add(size, Ordering::AcqRel) + size > WINDOW {
                    return Err(Error::malformed("machine channel window"));
                }
                channel.arrive(Some(frame.payload))?;
            }
            Kind::End => {
                channel.arrive(None)?;
            }
            Kind::Credit => {
                let taken = <[u8; 4]>::try_from(frame.payload.as_slice())
                    .map_err(|_| Error::malformed("machine channel credit"))?;
                let taken = u32::from_be_bytes(taken) as usize;
                if channel.credit.available_permits().saturating_add(taken) > WINDOW {
                    return Err(Error::malformed("machine channel credit"));
                }
                channel.credit.add_permits(taken);
            }
            Kind::Reset => {
                if let Some(channel) = channels.remove(&frame.channel) {
                    channel.over.cancel();
                }
            }
            Kind::Setup | Kind::Open => return Err(Error::malformed("machine frame order")),
        }
        Ok(())
    }

    /// Join a channel to `stream` until both directions have ended.
    pub async fn carry<S: AsyncRead + AsyncWrite>(&self, channel: Attached, stream: S) {
        let Attached {
            id,
            mut arrived,
            waiting,
            credit,
            over,
        } = channel;
        let (mut input, mut output) = tokio::io::split(stream);
        let up = async {
            let mut chunk = vec![0; CHUNK];
            loop {
                let length = input.read(&mut chunk).await?;
                if length == 0 {
                    return self.send(Frame::new(Kind::End, id, Vec::new())).await;
                }
                credit
                    .acquire_many(length as u32)
                    .await
                    .map_err(|_| Error::absent("machine channel"))?
                    .forget();
                let payload = chunk[..length].to_vec();
                self.send(Frame::new(Kind::Data, id, payload)).await?;
            }
        };
        let down = async {
            while let Some(Some(bytes)) = arrived.recv().await {
                output.write_all(&bytes).await?;
                waiting.fetch_sub(bytes.len(), Ordering::AcqRel);
                let taken = (bytes.len() as u32).to_be_bytes().to_vec();
                self.send(Frame::new(Kind::Credit, id, taken)).await?;
            }
            output.shutdown().await?;
            Ok::<_, Error>(())
        };
        let ended = tokio::select! {
            () = over.cancelled() => return,
            ended = async { tokio::try_join!(up, down) } => ended,
        };
        self.locked().remove(&id);
        if ended.is_err() {
            let _ = self.send(Frame::new(Kind::Reset, id, Vec::new())).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Two links joined to each other, each with a task that dispatches what arrives.
    fn pair() -> (Link, Link) {
        let (near, far) = tokio::io::duplex(1024);
        let ends = [near, far].map(|end| {
            let (mut input, output) = tokio::io::split(end);
            let (link, _) = Link::new(output);
            let receiver = link.clone();
            tokio::spawn(async move {
                while let Ok(frame) = read(&mut input).await {
                    receiver.dispatch(frame).unwrap();
                }
            });
            link
        });
        ends.into()
    }

    #[tokio::test]
    async fn an_unread_channel_does_not_hold_up_another() {
        let (left, right) = pair();
        let mut held = Vec::new();
        for link in [&left, &right] {
            for id in [1, 2] {
                let (outside, inside) = tokio::io::duplex(1024);
                let (channel, link) = (link.attach(id), link.clone());
                tokio::spawn(async move { link.carry(channel, inside).await });
                held.push(outside);
            }
        }
        let [mut stuck, mut asking, _unread, answering] = <[_; 4]>::try_from(held).unwrap();
        tokio::spawn(async move { stuck.write_all(&vec![7; 4 * WINDOW]).await });
        let echo = tokio::spawn(async move {
            let (mut input, mut output) = tokio::io::split(answering);
            tokio::io::copy(&mut input, &mut output).await.unwrap();
            output.shutdown().await.unwrap();
        });
        let sent: Vec<u8> = (0..3 * WINDOW).map(|n| (n % 251) as u8).collect();
        let (mut input, mut output) = tokio::io::split(&mut asking);
        let mut received = Vec::new();
        let work = async {
            tokio::join!(
                async {
                    output.write_all(&sent).await.unwrap();
                    output.shutdown().await.unwrap();
                },
                async { input.read_to_end(&mut received).await.unwrap() },
            )
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), work)
            .await
            .expect("the other channel's bytes arrive");
        assert_eq!(received, sent);
        echo.await.unwrap();
    }

    #[tokio::test]
    async fn more_than_the_window_is_refused() {
        let (link, _) = Link::new(tokio::io::sink());
        let _channel = link.attach(1);
        let chunk = || Frame::new(Kind::Data, 1, vec![0; CHUNK]);
        for _ in 0..WINDOW / CHUNK {
            link.dispatch(chunk()).unwrap();
        }
        assert!(link.dispatch(chunk()).is_err());
        let credit = Frame::new(Kind::Credit, 1, 1_u32.to_be_bytes().to_vec());
        assert!(link.dispatch(credit).is_err(), "credit that was never used");
    }

    proptest! {
        /// §22.8: the machine's own system writes these bytes. Whatever they are, reading them
        /// ends, no frame exceeds its limit and no channel holds more than its window.
        #[test]
        fn what_a_machine_writes_never_panics_or_exceeds_the_limits(
            frames in prop::collection::vec(
                (0_u8..8, 0_u32..4, prop::collection::vec(any::<u8>(), 0..64)),
                0..32,
            ),
            raw in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            let mut written: Vec<u8> = frames
                .iter()
                .flat_map(|(kind, channel, payload)| {
                    let length = (payload.len() as u32).to_be_bytes();
                    [&[*kind][..], &channel.to_be_bytes(), &length, payload].concat()
                })
                .collect();
            written.extend(raw);
            let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
            runtime.block_on(async {
                let (link, _) = Link::new(tokio::io::sink());
                let channel = link.attach(1);
                let mut input = &written[..];
                while let Ok(frame) = read(&mut input).await {
                    prop_assert!(frame.payload.len() <= MAX_FRAME);
                    let _ = frame.read_setup::<serde_json::Value>();
                    if link.dispatch(frame).is_err() {
                        break;
                    }
                }
                prop_assert!(channel.credit.available_permits() <= WINDOW);
                Ok(())
            })?;
        }
    }

    #[tokio::test]
    async fn frames_without_content_are_limited_too() {
        for kind in [Kind::Data, Kind::End] {
            let (link, _) = Link::new(tokio::io::sink());
            let _channel = link.attach(1);
            let refused =
                (0..=2 * WINDOW).any(|_| link.dispatch(Frame::new(kind, 1, Vec::new())).is_err());
            assert!(refused, "{kind:?}");
        }
    }
}
