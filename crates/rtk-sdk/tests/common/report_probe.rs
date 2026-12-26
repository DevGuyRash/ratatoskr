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

pub struct Probe<T> {
    pub inner: T,
    pub watch: Watch,
    pub seen: Arc<AtomicUsize>,
}

impl Connector for Probe<WssConnector> {
    type Transport = Probe<WssTransport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        if !matches!(self.watch, Watch::Write { cut: false, .. })
            && self.seen.load(Ordering::SeqCst) > 0
        {
            return Err(TransportError::Closed.into());
        }
        let (inner, exporter) = self.inner.connect().await?;
        Ok((
            Probe {
                inner,
                watch: self.watch.clone(),
                seen: self.seen.clone(),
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
        let reports = rtk_sdk::SessionBatch::open(&frame).is_ok_and(|batch| {
            batch.statement.frames.iter().any(|item| {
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
        });
        self.inner.send(frame).await?;
        if reports {
            self.seen.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
    async fn recv(&mut self) -> Result<Frame, TransportError> {
        if matches!(self.watch, Watch::Write { cut: true, .. })
            && self.seen.load(Ordering::SeqCst) > 0
        {
            return Err(TransportError::Closed);
        }
        let frame = self.inner.recv().await?;
        if let Watch::Read { space, blocked } = &self.watch
            && frame
                .open::<rtk_broker::wire::KeptReports>()
                .is_ok_and(|p| p.space == *space)
            && (self.seen.fetch_add(1, Ordering::SeqCst) == 0 || blocked.load(Ordering::SeqCst))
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
