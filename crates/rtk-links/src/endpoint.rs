//! Endpoint↔broker lifecycle frames for ordinary links (PRD §13.4, §13.5, §13.8, §4.3).
//!
//! Every request is a device-signed RCE statement carried by the session's `domain_request`; no
//! frame carries a fragment, a holder credential, a passphrase or an effect key. The broker
//! registers one handler for the ops below under the capability of each level it serves
//! (`link.l0`, `link.l1`, `link.l2`). Listing and the signed inventory span all levels.
//! Creating or managing a single link requires the capability for that level.
use crate::{
    Error, Result,
    machine::{Declaration, IpClass, LinkRecord, State},
};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::Statement;
use rtk_types::{Generation, LinkId, LinkLevel, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Create a link: `Signed<wire::CreateRequest>`; the reply is the `LinkId`.
pub const CREATE: &str = "link.create";
/// Create an L0 handle, which has no attempt to journal: `Signed<wire::CreateHandle>`; the
/// reply is the `LinkId`. Offered under `link.l0` only.
pub const CREATE_HANDLE: &str = "link.create-handle";
/// Read one link's metadata: `Signed<LinkQuery>`; the reply is a [`LinkInfo`].
pub const GET: &str = "link.get";
/// List a space's links: `Signed<LinkListQuery>`; the reply is a `Vec<LinkInfo>`.
pub const LIST: &str = "link.list";
/// Ask for the space's current room indicator, including links made before admission.
pub const INVENTORY: &str = "link.inventory";
/// Revoke a link journal-first: `Signed<LinkQuery>`; the reply is a [`LinkRevoked`].
pub const REVOKE: &str = "link.revoke";
/// End serving after a burn, a tightening or loss of authority: `Signed<wire::InvalidateLink>`;
/// the reply is a [`LinkRevoked`].
pub const INVALIDATE: &str = "link.invalidate";

/// End-only operations remain available after withdrawal (§23.4). These
/// still require the ordinary signed request and the broker's owner checks.
pub fn ends_serving(cap: &str, op: &str) -> bool {
    matches!(cap, "link.l0" | "link.l1" | "link.l2" | "link.l3")
        && matches!(op, REVOKE | INVALIDATE)
}

/// The capability a frame about a link of `level` travels under.
pub fn capability(level: LinkLevel) -> &'static str {
    match level {
        LinkLevel::L0 => "link.l0",
        LinkLevel::L1 => "link.l1",
        LinkLevel::L2 => "link.l2",
        LinkLevel::L3 => "link.l3",
    }
}

macro_rules! statement {
    ($name:ty, $domain:literal) => {
        impl Statement for $name {
            fn statement_class(&self) -> StatementClass {
                StatementClass::new($domain, KeyClass::Device)
            }
        }
    };
}

/// Address one link of one space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkQuery {
    pub space: SpaceId,
    pub link: LinkId,
}
statement!(LinkQuery, "ratatoskr.link.query/1");

/// A page of a space's links, in ID order after `after`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkListQuery {
    pub space: SpaceId,
    pub after: Option<LinkId>,
    pub limit: u16,
}
statement!(LinkListQuery, "ratatoskr.link.list/1");

/// A fresh challenge for a single fenced read (§13.8).
#[derive(Clone, Serialize, Deserialize)]
pub struct InventoryQuery {
    pub space: SpaceId,
    pub nonce: [u8; 32],
}
statement!(InventoryQuery, "ratatoskr.link.inventory-query/1");

/// Fixed-size projection. In particular, no source references, skipped messages, URL,
/// credential, ciphertext or usage history travels with the indicator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveLink {
    pub creator: rtk_types::PrincipalId,
    pub level: LinkLevel,
    pub verb: crate::LinkVerb,
    pub mode: crate::RetrievalMode,
    pub expiry: Timestamp,
    pub uses: Option<u32>,
    pub approve_on_redeem: bool,
}
impl From<&Declaration> for LiveLink {
    fn from(d: &Declaration) -> Self {
        Self {
            creator: d.creator,
            level: d.level,
            verb: d.verb,
            mode: d.mode,
            expiry: d.expiry,
            uses: d.uses,
            approve_on_redeem: d.approve_on_redeem,
        }
    }
}
impl LiveLink {
    /// Who gets what by the link (§13.5, §13.8).
    pub fn audience(&self) -> &'static str {
        crate::machine::audience(self.level, self.verb, self.approve_on_redeem)
    }
}

/// The sequencer's complete answer, bounded by the space index (§13.8).
#[derive(Clone, Serialize, Deserialize)]
pub struct LinkInventory {
    pub space: SpaceId,
    pub nonce: [u8; 32],
    pub live: BTreeMap<LinkId, LiveLink>,
}
impl Statement for LinkInventory {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.link.inventory/1", KeyClass::Broker)
    }
}

/// What a space member may read about a link: the declaration it was created under, its state
/// now, and the broker's own observations (§13.8). Never ciphertext or a credential hash. The
/// broker cannot see whether a fetch ended in a successful decryption, and this says so by
/// carrying counts of fetches and redemptions only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkInfo {
    pub declaration: Declaration,
    pub state: State,
    pub ciphertext_present: bool,
    pub fetches: u64,
    pub redemptions: u32,
    pub ip_classes: BTreeMap<IpClass, u64>,
}

impl LinkRecord {
    /// The member-visible projection of this row at `now`.
    pub fn info(&self, now: Timestamp) -> LinkInfo {
        LinkInfo {
            declaration: self.declaration.clone(),
            state: self.state(now),
            ciphertext_present: self.ciphertext_available,
            fetches: self.fetches,
            redemptions: self.redemptions,
            ip_classes: self.ips.clone(),
        }
    }
}

/// Where a revocation landed in the authority journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRevoked {
    pub generation: Generation,
    pub position: u64,
}

/// Activate a plan under the SDK's actual EffectRunner attempt. The typed request fixes every
/// semantic field of the declaration (`args`); only its zero ledger placeholder is replaced by
/// the ledger entry the runner's attempt made, so a retry cannot collide with an earlier
/// attempt. The runner's argument commitment binds the operation, the draft, the public URL
/// (`target`) and the effect, under the endpoint's effect key.
pub fn activate_runner(
    plan: crate::machine::CreationPlan,
    ledger: &rtk_labels::DisclosureLedger,
    effect_key: &rtk_crypto::EffectKey,
    op: &str,
    args: &[u8],
    target: &str,
    now: Timestamp,
) -> Result<crate::machine::LedgeredLink> {
    let draft: Declaration = rtk_codec::from_slice(args)?;
    let actual = plan.declaration();
    let mut normalized = actual.clone();
    normalized.ledger = rtk_proto::LedgerId::from_bytes([0; 16]);
    if draft != normalized || op != format!("link:create:{:?}", actual.level) {
        return Err(Error::denied());
    }
    let public = crate::urls::PublicLinkUrl::parse(target)?;
    if public.id() != actual.link
        || actual
            .gateway
            .as_ref()
            .is_some_and(|gateway| gateway.origin != public.origin().as_str())
    {
        return Err(Error::denied());
    }
    crate::machine::check_ledger(
        ledger,
        actual,
        rtk_proto::DisclosurePath::Link(actual.level),
        now,
    )?;
    let entry = ledger.entry(actual.ledger).ok_or_else(Error::denied)?;
    let attempt = entry.attempt();
    if attempt.executor != actual.device
        || attempt.effect_class != plan.operation().effect_class
        || attempt.time < actual.created_at
        || rtk_crypto::args_commitment(effect_key, op, args, target, &attempt.effect_id)?
            != attempt.args_commitment.0
    {
        return Err(Error::denied());
    }
    Ok(crate::machine::LedgeredLink(actual.clone()))
}
