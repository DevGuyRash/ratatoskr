//! What a server sees of its own two journals when somebody asks (§3.9, §19): the only place
//! from which their independence and reach can be observed. A member reads it as the operator's
//! statement: signed by the server, and no proof against a server that lies.
use crate::journal::{Journals, ServingMode};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Scope, Statement};
use rtk_store::{JournalStore, Qualification};
use rtk_types::Timestamp;
use serde::{Deserialize, Serialize};

/// One journal as the server reached it just now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalSeen {
    /// Where it is kept.
    pub store: Qualification,
    /// Whether its head could be read.
    pub reachable: bool,
}

impl JournalSeen {
    /// Whether an entry survives the loss of the primary store (§19).
    pub fn independent(&self) -> bool {
        matches!(self.store, Qualification::Independent { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalReport {
    pub authority: JournalSeen,
    pub evidence: JournalSeen,
    pub mode: ServingMode,
    /// The running server's §3.9 setting. External sinks make their own promises.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_retention: Option<rtk_types::DurationMs>,
    pub at: Timestamp,
}

impl Statement for JournalReport {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.broker.journal-report", KeyClass::Broker)
    }
}

pub(crate) async fn report<P, J: JournalStore>(
    journals: &Journals<P, J>,
    mode: ServingMode,
    bounds: &rtk_types::SecurityBounds,
    at: Timestamp,
) -> JournalReport {
    async fn seen<J: JournalStore>(journal: &J) -> JournalSeen {
        JournalSeen {
            store: journal.qualification(),
            reachable: journal.head(Scope::Deployment).await.is_ok(),
        }
    }
    JournalReport {
        authority: seen(&journals.authority).await,
        evidence: seen(&journals.evidence).await,
        mode,
        dedup_retention: Some(bounds.dedup_retention()),
        at,
    }
}
