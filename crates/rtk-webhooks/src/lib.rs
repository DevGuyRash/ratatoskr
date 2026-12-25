//! Services: Standard Webhooks egress and ingest (PRD §17.3, §25 C1 and E4).
//!
//! This crate keeps wire signatures and CloudEvents envelopes separate from the delivery
//! machine. Network sends use [`rtk_net::Network`]; retry and egress authorization use
//! [`rtk_delivery`] rather than a second effect machine. Every verifier receives an injected
//! [`rtk_types::Timestamp`], and every public error implements [`rtk_types::HasOutcome`].
#![forbid(unsafe_code)]

pub mod cloudevents;
pub mod dispatcher;
mod error;
pub mod event;
pub mod http_signatures;
pub mod ingest;
pub mod member;
pub mod records;
pub mod registration;
pub mod rotation;
pub mod selector;
pub mod send;
pub mod signing;
pub mod workers;

pub use error::{Error, Result};
pub use signing::{
    Ed25519SigningKey, Ed25519VerifyingKey, SignedWebhookHeaders, SigningMode, TrustedKey,
    VerifiedWebhook, WebhookSigner,
};
