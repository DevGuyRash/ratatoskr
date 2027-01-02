//! One round of everything a bridge process does (PRD §17.5 bridge role, §17.6).
//!
//! Each round serves the admission handoffs of the spaces its operator names, adopts newly
//! announced attachments, and for each attachment mirrors outbound, takes inbound events and
//! answers the dialogue of its members and the requests of platform users to start talking. It leaves
//! the spaces where its attachment ended. A fault in any one step is recorded in the round's report
//! and never stops another step, another attachment or the next round.
use crate::Result;
use crate::bridge::{Adoption, Bridge, Handoffs};
use crate::dialogue::DialogueReport;
use crate::inbound::{InboundReport, InboundSource};
use crate::ingest::AttachmentSource;
use crate::mirror::MirrorReport;
use crate::outbound::PlatformTransport;
use crate::start::StartReport;
use rtk_env::log::{Step, note};
use rtk_types::{PrincipalId, RegistrationId, SpaceId};
use std::sync::Arc;

/// A space the operator serves, and who made it. An ID names nobody, so the operator says whose
/// space it has to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Served {
    pub id: SpaceId,
    pub creator: PrincipalId,
}

/// A bridge, where it takes platform events from, and the spaces its operator serves.
pub struct Service<T, S, F> {
    /// Shared with whatever receives platform events outside the rounds (a webhook listener).
    pub bridge: Arc<Bridge<T>>,
    pub source: S,
    pub files: F,
    /// Spaces whose invitations this bridge answers: the operator names them, because a bridge
    /// that is not yet a member can see nothing of a space.
    pub spaces: Vec<Served>,
    /// The template a bridged pair space is made from when a platform user starts talking.
    pub pair_template: rtk_policy::TemplateDocument,
}

/// What a round did for one attachment. Each step's fault is its own `Err`.
#[derive(Debug)]
pub struct AttachmentRound {
    pub registration: RegistrationId,
    pub mirror: Result<MirrorReport>,
    pub inbound: Result<InboundReport>,
    pub dialogue: Result<DialogueReport>,
    pub starts: Result<StartReport>,
}

/// What a round did.
#[derive(Debug)]
pub struct Round {
    pub handoffs: Vec<(SpaceId, Result<Handoffs>)>,
    pub adopted: Result<Vec<Adoption>>,
    /// Files kept for a provider to fetch, of which those that ended are dropped.
    pub media: Result<()>,
    pub attachments: Vec<AttachmentRound>,
    /// The spaces this bridge is leaving because its attachment there ended.
    pub left: Vec<(SpaceId, Result<bool>)>,
}

impl<T: PlatformTransport, S: InboundSource, F: AttachmentSource> Service<T, S, F> {
    async fn reader(&self, attachments: &[RegistrationId]) -> Option<RegistrationId> {
        let mut pair = None;
        // During renewal prefer the newest ready attachment of the same space.
        for id in attachments.iter().rev() {
            let registration = match self.bridge.registration(*id).await {
                Ok(registration) => registration,
                Err(error) => {
                    note!(
                        Warn,
                        Step::Bridge,
                        "attachment cannot be opened to choose the platform reader",
                        registration = id,
                        outcome = error.0
                    );
                    continue;
                }
            };
            if !registration.is_live(self.bridge.clock.now()).await
                || !self.bridge.ready(*id).await.unwrap_or(false)
            {
                continue;
            }
            match registration.is_pair().await {
                Ok(false) => return Some(*id),
                Ok(true) => pair = pair.or(Some(*id)),
                Err(error) => note!(
                    Warn,
                    Step::Bridge,
                    "attachment passed over as the platform reader",
                    registration = id,
                    outcome = error.0
                ),
            }
        }
        pair
    }

    pub async fn round(&self) -> Round {
        let mut round = Round {
            handoffs: Vec::new(),
            adopted: Ok(Vec::new()),
            media: Ok(()),
            attachments: Vec::new(),
            left: Vec::new(),
        };
        for space in &self.spaces {
            round
                .handoffs
                .push((space.id, self.bridge.serve_handoffs(space).await));
        }
        round.adopted = self.bridge.adopt().await;
        round.media = self.bridge.sweep_media().await;
        let attachments = match self.bridge.attachments().await {
            Ok(attachments) => attachments,
            Err(error) => {
                note!(
                    Error,
                    Step::Bridge,
                    "round ends: held attachments not readable",
                    outcome = error.0
                );
                return round;
            }
        };
        // One platform connection serves every attachment, so one of them reads it for all: the
        // attachment itself while there is one, and otherwise a pair a platform user started.
        let reader = self.reader(&attachments).await;
        let mut spaces: std::collections::BTreeSet<_> =
            self.spaces.iter().map(|space| space.id).collect();
        for id in attachments {
            let registration = match self.bridge.registration(id).await {
                Ok(registration) => {
                    spaces.insert(registration.config().space);
                    registration
                }
                Err(error) => {
                    round.attachments.push(AttachmentRound {
                        registration: id,
                        mirror: Err(error),
                        inbound: Ok(InboundReport::default()),
                        dialogue: Ok(DialogueReport::default()),
                        starts: Ok(StartReport::default()),
                    });
                    continue;
                }
            };
            // A burn still withdraws an old post after detachment or expiry.
            if !registration.is_live(self.bridge.clock.now()).await {
                if !matches!(registration.ended(self.bridge.clock.now()).await, Ok(true)) {
                    note!(
                        Warn,
                        Step::Bridge,
                        "registration liveness uncertain, preserving pending deliveries",
                        registration = id
                    );
                    continue;
                }
                let mirror = self.bridge.withdraw_ended(&registration).await;
                if !matches!(&mirror, Ok(report) if report.deletions.is_empty() && report.deferred.is_none())
                {
                    round.attachments.push(AttachmentRound {
                        registration: id,
                        mirror,
                        inbound: Ok(InboundReport::default()),
                        dialogue: Ok(DialogueReport::default()),
                        starts: Ok(StartReport::default()),
                    });
                }
                if registration.config().matrix_relay()
                    && !registration
                        .get::<bool>("matrix-ended")
                        .await
                        .unwrap_or(None)
                        .unwrap_or(false)
                {
                    match self.source.retire(&registration).await {
                        Ok(()) => {
                            let _ = registration.put("matrix-ended", true).await;
                        }
                        Err(error) => {
                            note!(
                                Warn,
                                Step::Bridge,
                                "Matrix device of an ended attachment not retired; tried again next round",
                                registration = id,
                                outcome = error.0
                            )
                        }
                    }
                }
                continue;
            }
            // Listen before speaking: a platform read from a position tells of nothing said before the
            // bridge took one, and somebody may answer its first post at once.
            let inbound = if reader == Some(id) || registration.config().matrix_relay() {
                self.bridge
                    .inbound_pass(
                        &registration,
                        &self.source,
                        &self.files,
                        &*self.bridge.client,
                    )
                    .await
            } else {
                Ok(InboundReport::default())
            };
            let mirror = self.bridge.mirror_pass(&registration).await;
            if let Err(error) = self.bridge.serve_updates(&registration).await {
                note!(
                    Warn,
                    Step::Bridge,
                    "summary update waits for the next round",
                    registration = id,
                    outcome = error.0
                );
            }
            let dialogue = self.bridge.serve_dialogue(&registration).await;
            // Platform users' requests to start talking were taken by the inbound pass; they are
            // answered once the attachment is ready, in order.
            let starts = self
                .bridge
                .serve_starts(&registration, &self.pair_template)
                .await;
            round.attachments.push(AttachmentRound {
                registration: id,
                mirror,
                inbound,
                dialogue,
                starts,
            });
        }
        for space in spaces {
            let left = self.bridge.leave_where_ended(space).await;
            round.left.push((space, left));
        }
        round
    }
}
