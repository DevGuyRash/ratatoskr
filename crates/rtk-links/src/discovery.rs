//! Exact-match handle operations. The authority owns issuance; the org's home KT supplies
//! authenticated namespace state. No enumeration/prefix-search API exists here.
use crate::{Error, Result};
use rtk_identity::{HandleNamespace, HandleResolution, normalize_handle};
use rtk_types::{Outcome, PrincipalId, Timestamp};

/// Decisions from the broker's caller/identity/org rate limiters, evaluated on each request.
#[derive(Clone, Copy, Debug)]
pub struct RateDecision {
    pub caller: bool,
    pub identity: bool,
    pub org: bool,
}
impl RateDecision {
    pub fn allowed(self) -> bool {
        self.caller && self.identity && self.org
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedHandle {
    pub display: String,
    pub principal: PrincipalId,
    pub forwarded: bool,
}

/// The org's authenticated home-KT routing information, pinned through its root by the
/// authority driver. Network retrieval uses rtk-net (optionally its oblivious transport).
pub struct HomeKt<'a> {
    pub org: &'a str,
    pub origin: &'a str,
    pub root: &'a rtk_identity::OrgRoot,
    pub vrf: rtk_kt::VrfPublicKey,
}
pub fn verify_handle_lookup(
    query: &str,
    home: &HomeKt<'_>,
    rates: RateDecision,
    freshness: &rtk_kt::KtFreshness,
    result: &rtk_kt::LookupResult,
    now: Timestamp,
) -> Result<ResolvedHandle> {
    if !rates.allowed() {
        return Err(Error::new(Outcome::Overloaded, "handle lookup rate limit"));
    }
    if query.len() > 2048 {
        return Err(Error::hidden());
    }
    let handle = normalize_handle(query).map_err(|_| Error::hidden())?;
    if home.root.is_compromised() || handle.org != home.org {
        return Err(Error::hidden());
    }
    let head = freshness.require_fresh(now)?;
    if head.head().origin != home.origin {
        return Err(Error::hidden());
    }
    let rtk_kt::LookupResult::Found(response) = result else {
        return Err(Error::hidden());
    };
    if response.head != *head.head()
        || response.identifier != rtk_kt::LookupIdentifier::Handle(handle.as_str())
    {
        return Err(Error::hidden());
    }
    let entry = rtk_kt::verify_lookup(response, home.vrf)?;
    Ok(ResolvedHandle {
        display: handle.as_str(),
        principal: entry.principal,
        forwarded: false,
    })
}

pub fn resolve_handle(
    namespace: &HandleNamespace<'_>,
    query: &str,
    rates: RateDecision,
    now: Timestamp,
) -> Result<ResolvedHandle> {
    if !rates.allowed() {
        return Err(Error::new(Outcome::Overloaded, "handle lookup rate limit"));
    }
    if query.len() > 2048 {
        return Err(Error::hidden());
    }
    let handle = normalize_handle(query).map_err(|_| Error::hidden())?;
    if handle.org != namespace.org() {
        return Err(Error::hidden());
    }
    let (principal, forwarded) = match namespace.resolve(&handle.as_str(), now) {
        HandleResolution::Principal(p) => (p, false),
        HandleResolution::Retired { forward: Some(f) } => (f.principal, true),
        HandleResolution::Retired { forward: None } => {
            return Err(Error::new(Outcome::HandleRetired, "handle retired"));
        }
        HandleResolution::NotFound => return Err(Error::hidden()),
    };
    Ok(ResolvedHandle {
        display: handle.as_str(),
        principal,
        forwarded,
    })
}
