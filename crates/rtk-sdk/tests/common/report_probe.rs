//! Interrupt a real report exchange at the WSS boundary (§6.4, §9.2).
use rtk_proto::{Frame, FrameTransport, TransportError};
use rtk_sdk::{Connector, WssConnector, WssTransport};
use rtk_types::{MessageRef, Outcome, SpaceId};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[derive(Clone)]
pub enum Watch {
    Write {
        message: MessageRef,
        denial: bool,
        cut: bool,
    },
    // Refuse the first page and any further reads while blocked, all on one connection.
    Read {
        space: SpaceId,
        blocked: Arc<AtomicBool>,
    },
}

#[derive(Default)]
pub struct Observed {
    pub seen: AtomicUsize,
    pub accepted: AtomicBool,
}

pub struct Probe<T> {
    inner: T,
    watch: Watch,
    observed: Arc<Observed>,
    pending: Option<u64>,
    /// Leave this ordered notice behind while allowing the authenticated feed through.
    pub hold_burn: Option<MessageRef>,
}

impl Probe<WssConnector> {
    pub fn new(inner: WssConnector, watch: Watch) -> (Self, Arc<Observed>) {
        let observed = Arc::new(Observed::default());
        (
            Self {
                inner,
                watch,
                observed: observed.clone(),
                pending: None,
                hold_burn: None,
            },
            observed,
        )
    }
}

impl Connector for Probe<WssConnector> {
    type Transport = Probe<WssTransport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        if self.observed.seen.load(Ordering::SeqCst) > 0 {
            return Err(TransportError::Closed.into());
        }
        let (inner, exporter) = self.inner.connect().await?;
        Ok((
            Probe {
                inner,
                watch: self.watch.clone(),
                observed: self.observed.clone(),
                pending: None,
                hold_burn: self.hold_burn,
            },
            exporter,
        ))
    }
}

impl FrameTransport for Probe<WssTransport> {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }
    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        let Watch::Write {
            message, denial, ..
        } = self.watch
        else {
            return self.inner.send(frame).await;
        };
        let corr = rtk_sdk::SessionBatch::open(&frame).ok().and_then(|batch| {
            batch
                .statement
                .frames
                .iter()
                .find(|item| {
                    if denial {
                        item.open::<rtk_proto::Denial>()
                            .is_ok_and(|d| d.message == message)
                    } else {
                        item.open::<rtk_proto::Receipts>().is_ok_and(|page| {
                            page.receipts.iter().any(|receipt| {
                                receipt.statement.subject()
                                    == &rtk_proto::ReceiptSubject::Message(message)
                                    && receipt.statement.kind()
                                        == rtk_proto::ReceiptKind::DeliveredToEndpoint
                            })
                        })
                    }
                })
                .map(|item| item.corr)
        });
        self.inner.send(frame).await?;
        if corr.is_some() {
            self.pending = corr;
            self.observed.seen.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
    async fn recv(&mut self) -> Result<Frame, TransportError> {
        if matches!(self.watch, Watch::Write { cut: true, .. }) && self.pending.is_some() {
            return Err(TransportError::Closed);
        }
        let frame = loop {
            let frame = self.inner.recv().await?;
            if let Some(target) = self.hold_burn
                && let Ok(delivery) = frame.open::<rtk_broker::wire::NoticeDeliver>()
                && let rtk_broker::wire::Notice::Burn(notice) = delivery.notice
                && (notice.space, notice.seq) == (target.space, target.seq)
            {
                self.observed.seen.fetch_add(1, Ordering::SeqCst);
                continue;
            }
            break frame;
        };
        if self.pending == Some(frame.corr) && frame.open::<rtk_broker::wire::Accepted>().is_ok() {
            self.observed.accepted.store(true, Ordering::SeqCst);
        }
        if self.hold_burn.is_none()
            && let Watch::Read { space, blocked } = &self.watch
            && frame
                .open::<rtk_broker::wire::KeptReports>()
                .is_ok_and(|p| p.space == *space)
            && (self.observed.seen.fetch_add(1, Ordering::SeqCst) == 0
                || blocked.load(Ordering::SeqCst))
        {
            return Frame::wrap(
                frame.corr,
                &rtk_proto::Refused {
                    outcome: Outcome::JournalUnavailable,
                },
            )
            .map_err(Into::into);
        }
        Ok(frame)
    }
}
