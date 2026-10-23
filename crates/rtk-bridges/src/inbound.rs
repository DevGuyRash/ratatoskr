//! The inbound pass of a mirror bridge (PRD §17.6 inbound pipeline I1–I3, §17.3 ingest contract).
//!
//! A platform event reaches the bridge only through a source that already authenticated it (a
//! request signature, a bound custodian connection, a mailbox): `VerifiedEvent` cannot be built
//! from unverified bytes. The pass then drops the bridge's own posts, places the event in the
//! attachment's single bridged thread with the trust floor its sender's identity earns, and
//! hands it to the SDK as data. A source's cursor moves past an event only once the SDK holds
//! its receipt, so a crash replays an event into the same receipt, never into a second message.
use crate::bridge::{Bridge, transient};
use crate::error::mapped;
use crate::ingest::{AttachmentSource, VerifiedEvent};
use crate::registration::Registration;
use crate::{Error, Result};
use rtk_sdk::BlobTransport;
use rtk_types::Outcome;
use std::future::Future;

/// What a source hands over.
pub enum Inbound {
    Event(VerifiedEvent),
    #[cfg(all(unix, feature = "email"))]
    Mail(crate::transport::MailboxEvent),
}

/// A pull source of authenticated platform events for one attachment.
pub trait InboundSource: Send + Sync {
    /// Progress marker for one event: opaque to the pass, understood by `commit`.
    type Ack: Send;
    /// The next events after the committed position. A refused event is still returned (as an
    /// error) with its marker, so the position can move past it.
    fn next(
        &self,
        registration: &Registration,
    ) -> impl Future<Output = Result<Vec<(Result<Inbound>, Self::Ack)>>> + Send;
    /// Persist the position after the events up to and including `acks` have their receipts.
    fn commit(
        &self,
        registration: &Registration,
        acks: Vec<Self::Ack>,
    ) -> impl Future<Output = Result<()>> + Send;
}

/// What one inbound pass did for one attachment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InboundReport {
    /// Events sealed into the space.
    pub accepted: usize,
    /// Events dropped, each with the typed reason: the bridge's own posts, bot posts, another
    /// channel, a malformed or unsigned event.
    pub dropped: Vec<Outcome>,
    /// Why the pass stopped before the source ran dry.
    pub deferred: Option<Outcome>,
}

/// Events taken per pass from one source, bounding the time one attachment holds the loop.
const BATCHES: usize = 8;

impl<T> Bridge<T> {
    /// Place one authenticated event in the attachment's space. `Ok(true)` means it was sealed,
    /// `Ok(false)` that the SDK already held its receipt (a replay).
    pub async fn ingest_event<F: AttachmentSource, B: BlobTransport>(
        &self,
        registration: &Registration,
        inbound: Inbound,
        files: &F,
        blobs: &B,
    ) -> Result<bool> {
        self.sync(registration).await?;
        if !self.ready(registration.config().id).await? {
            return Err(Outcome::CapabilityAbsent.into());
        }
        self.ingest_ready(registration, inbound, files, blobs).await
    }

    async fn ingest_ready<F: AttachmentSource, B: BlobTransport>(
        &self,
        registration: &Registration,
        inbound: Inbound,
        files: &F,
        blobs: &B,
    ) -> Result<bool> {
        let config = registration.config();
        let now = self.clock.now();
        let ingest = self.ingest(config.id);
        let known = |event_id: String| async move {
            self.endpoint
                .ingest_receipt(config.id, event_id)
                .await
                .map_err(mapped)
        };
        let (outbox, replay, typed) = match inbound {
            Inbound::Event(event) => {
                // A request to start talking is addressed to the bridge itself. It enters no
                // space as a message: the bridge answers it, and nothing a platform user typed
                // is run as anyone's operation.
                if let Ok(message) = event.message()
                    && let Some(operation) = &message.operation
                    && operation.name == crate::start::START
                {
                    return self.accept_start(registration, &event, message).await;
                }
                let id = event.event_id().to_owned();
                let typed = event
                    .message()
                    .ok()
                    .and_then(|message| Some((id.clone(), message.operation?, message.account)));
                let replay = known(id).await?.is_some();
                let outbox = ingest
                    .accept_with_attachments(
                        &self.endpoint,
                        event,
                        &config.namespace,
                        now,
                        config.space,
                        files,
                        blobs,
                    )
                    .await?;
                (outbox, replay, typed)
            }
            #[cfg(all(unix, feature = "email"))]
            Inbound::Mail(mail) => {
                let outbox = ingest
                    .accept_mail(&self.endpoint, mail, config.space, now, blobs)
                    .await?;
                (outbox, false, None)
            }
        };
        self.client
            .wait_accepted(outbox, crate::bridge::WAIT)
            .await
            .map_err(mapped)?;
        // A typed operation is prose in the space; it becomes a proposal only for a linked
        // principal, who confirms it on an enrolled device (PRD §17.6).
        if let Some((event_id, operation, account)) = typed {
            self.propose_operation(registration, &event_id, operation, &account)
                .await?;
        }
        Ok(!replay)
    }

    /// An authenticated request to start talking, kept for the bridge's serving pass.
    async fn accept_start(
        &self,
        registration: &Registration,
        event: &VerifiedEvent,
        message: crate::ingest::InboundMessage,
    ) -> Result<bool> {
        let config = registration.config();
        drop(registration.admit_ingest(self.clock.now()).await?);
        if event.platform() != config.platform {
            return Err(Outcome::TargetMismatch.into());
        }
        let text = message
            .operation
            .as_ref()
            .and_then(|operation| operation.args.get("text"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        self.record_start(registration, event.event_id(), message.account, text)
            .await?;
        Ok(true)
    }

    async fn propose_operation(
        &self,
        registration: &Registration,
        event_id: &str,
        operation: crate::identity::Operation,
        account: &crate::identity::Account,
    ) -> Result<()> {
        let config = registration.config();
        let marker = crate::store::key("operation-proposed", &(config.id, event_id))?;
        if self
            .store
            .get::<bool>(marker.clone())
            .await?
            .unwrap_or(false)
        {
            return Ok(());
        }
        // An account with no link has no principal to confirm for it: the operation lapses.
        if let Some(link) = self.identities().linked(account).await? {
            let proposal = self
                .identities()
                .propose_operation(
                    Some(link.principal),
                    operation,
                    self.clock.now(),
                    &mut rtk_crypto::OsRng,
                )
                .await?;
            crate::dialogue::send(
                &self.endpoint,
                &self.client,
                config.space,
                &crate::dialogue::Dialogue::OperationProposal {
                    registration: config.id,
                    proposal,
                },
            )
            .await?;
        }
        self.store.put(marker, true).await
    }

    /// Pull from `source` and seal what it yields. A fault in one event never stops the pass:
    /// a definite refusal drops that event, and only a transient fault (the broker, a custodian
    /// connection) ends the pass early, leaving the source position before the event that met it.
    pub async fn inbound_pass<S: InboundSource, F: AttachmentSource, B: BlobTransport>(
        &self,
        registration: &Registration,
        source: &S,
        files: &F,
        blobs: &B,
    ) -> Result<InboundReport> {
        let mut report = InboundReport::default();
        self.sync(registration).await?;
        drop(registration.admit_ingest(self.clock.now()).await?);
        if !self.ready(registration.config().id).await? {
            return Ok(report);
        }
        'batches: for _ in 0..BATCHES {
            let batch = match source.next(registration).await {
                Ok(batch) => batch,
                Err(error) => {
                    report.deferred = Some(error.0);
                    break;
                }
            };
            if batch.is_empty() {
                break;
            }
            let mut acks = Vec::with_capacity(batch.len());
            for (inbound, ack) in batch {
                match inbound {
                    Err(Error(outcome)) => report.dropped.push(outcome),
                    Ok(inbound) => {
                        match self.ingest_ready(registration, inbound, files, blobs).await {
                            Ok(_) => report.accepted += 1,
                            Err(error) if transient(&error.0) => {
                                report.deferred = Some(error.0);
                                source.commit(registration, acks).await?;
                                break 'batches;
                            }
                            // The bridge's own post, a bot, another channel or a malformed event:
                            // nothing about it enters the space, and the source moves on.
                            Err(error) => report.dropped.push(error.0),
                        }
                    }
                }
                acks.push(ack);
            }
            source.commit(registration, acks).await?;
        }
        Ok(report)
    }
}
