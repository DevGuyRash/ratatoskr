//! Identity authority service for §4, §7.6, §7.11, §12.9 and decisions A3/F1/F4.
//!
//! Handlers persist through `rtk-store`'s journal-first protocol on SQLite or PostgreSQL.
//! The caller supplies the org's certified authority key, keystore, clock and bounded compute
//! pool. HTTP routing belongs to the broker/daemon. Ratatoskr security compositions remain
//! `unreviewed`; local journals and operator-run verifier deployments carry explicit labels.
#![forbid(unsafe_code)]
mod error;
mod persistence;
pub use error::{Error, Result};

mod authority;
pub use authority::*;
mod bearer;
pub use bearer::{BearerRng, EnrollmentBearer};
mod device_code;
pub use device_code::*;
mod transparency;
pub use transparency::STORAGE_KEY;
mod journal;
pub use journal::*;
mod handles;
pub use handles::{
    ControllerHandleRequest, Forward, ForwardRequest, HandleAction, HandleEvent, HandleLookup,
    Resolution,
};
mod revocation;
pub use revocation::*;
mod monitor;
pub use monitor::{
    BindingAuthorization, ExternalStatus, ForgeObservation, MonitorPage, MonitorRegistration,
    MonitoredBinding, PollSchedule, RecoveryRoleBindingAuthorization, StatusHighWater,
    StatusSource, poll_schedule,
};
#[cfg(feature = "openpgp")]
pub use monitor::{ExternalRevocation, verify_external_revocation};
mod binding;
pub use binding::{BindingSignature, ExternalBindingEvidence};
mod approval;
pub use approval::*;
mod opaque;
pub use opaque::*;
mod verifier;
pub use verifier::*;
