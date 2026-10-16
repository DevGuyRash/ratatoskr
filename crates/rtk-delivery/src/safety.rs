//! Authenticated safety-control intent and durable projections (PRD §14.4–14.7).
use crate::{Cancellation, CleanupStep, CooperativeInterrupt};
use rtk_types::{Generation, MessageRef, RequestId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SafetyCommand {
    Cancel {
        request: RequestId,
        cleanup: Vec<CleanupStep>,
        reason: String,
    },
    AcknowledgeCancellation {
        request: RequestId,
        generation: Generation,
    },
    Stopped {
        request: RequestId,
        generation: Generation,
    },
    Cleanup {
        request: RequestId,
        step: RequestId,
        generation: Generation,
    },
    CleanedUp {
        request: RequestId,
        generation: Generation,
    },
    AcknowledgeInterrupt {
        interrupt: MessageRef,
    },
    SafePoint {
        interrupt: MessageRef,
    },
    CouldNotInterrupt {
        interrupt: MessageRef,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SafetyView {
    Cancellation(Cancellation),
    Interrupt(CooperativeInterrupt),
}

/// A recipient's own sequenced cooperative-interrupt report (§14.6).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InterruptReport {
    pub recipient: rtk_types::PrincipalId,
    pub interrupt: CooperativeInterrupt,
}
