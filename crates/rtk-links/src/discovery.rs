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

/// Organization-root signed route, including both log verification and VRF keys.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HomeKtBinding {
    pub org: String,
    pub org_id: rtk_types::OrgId,
    pub origin: String,
    pub log_key: rtk_kt::TransparencyPublicKey,
    pub vrf: [u8; 32],
    pub issued_at: Timestamp,
    pub expiry: Timestamp,
}
impl rtk_proto::Statement for HomeKtBinding {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new("ratatoskr.handle.home/1", rtk_crypto::KeyClass::OrgRoot)
    }
}
pub struct HomeKt<'a> {
    binding: rtk_proto::Signed<HomeKtBinding>,
    root: &'a rtk_identity::OrgRoot,
}
impl<'a> HomeKt<'a> {
    pub fn verify(
        binding: rtk_proto::Signed<HomeKtBinding>,
        root: &'a rtk_identity::OrgRoot,
        now: Timestamp,
    ) -> Result<Self> {
        let home = Self { binding, root };
        home.current(now)?;
        Ok(home)
    }
    fn current(&self, now: Timestamp) -> Result<&HomeKtBinding> {
        let b = self.binding.verify(&self.root.key())?;
        if self.root.is_compromised()
            || b.org_id != self.root.org()
            || now < b.issued_at
            || now >= b.expiry
            || normalize_handle(&format!("route@{}", b.org)).is_err()
        {
            return Err(Error::hidden());
        }
        rtk_kt::VrfPublicKey::from_bytes(b.vrf)?;
        Ok(b)
    }
}
/// An opted-in forward signed by an existing device of the old principal and committed
/// in KT by a HandleForward consent digest and the retired handle's forward_until.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HandleForward {
    pub handle: String,
    pub device: rtk_types::DeviceId,
    pub successor: PrincipalId,
    pub org: String,
    pub issued_at: Timestamp,
    pub until: Timestamp,
}
impl rtk_proto::Statement for HandleForward {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new("ratatoskr.handle.forward/1", rtk_crypto::KeyClass::Device)
    }
}
#[allow(clippy::too_many_arguments)]
pub fn verify_handle_lookup(
    query: &str,
    home: &HomeKt<'_>,
    rates: RateDecision,
    freshness: &rtk_kt::KtFreshness,
    result: &rtk_kt::LookupResult,
    checkpoint: &rtk_kt::CheckpointNote,
    forward: Option<&rtk_proto::Signed<HandleForward>>,
    now: Timestamp,
) -> Result<ResolvedHandle> {
    if !rates.allowed() {
        return Err(Error::new(Outcome::Overloaded, "handle lookup rate limit"));
    }
    if query.len() > 2048 {
        return Err(Error::hidden());
    }
    let handle = normalize_handle(query).map_err(|_| Error::hidden())?;
    let binding = home.current(now)?;
    if handle.org != binding.org {
        return Err(Error::hidden());
    }
    let head = freshness.require_fresh(now)?;
    checkpoint.verify_log_signature(&binding.log_key)?;
    if head.head().origin != binding.origin || checkpoint.head() != head.head() {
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
    let vrf = rtk_kt::VrfPublicKey::from_bytes(binding.vrf)?;
    match rtk_kt::verify_lookup(response, vrf) {
        Ok(entry) => Ok(ResolvedHandle {
            display: handle.as_str(),
            principal: entry.principal,
            forwarded: false,
        }),
        Err(rtk_kt::KtError::HandleRetired) => {
            // verify_lookup checks the complete VRF/map/inclusion proof before returning
            // HandleRetired. Do not accept any other error as proof of retirement.
            let retired = || Error::new(Outcome::HandleRetired, "handle retired");
            let signed = forward.ok_or_else(retired)?;
            let entry = &response.entry;
            let cert = entry
                .devices
                .iter()
                .find(|c| c.principal == entry.principal && c.device == signed.statement.device)
                .ok_or_else(retired)?;
            let f = signed.verify(&cert.device_key)?;
            let digest = rtk_proto::tagged_digest("ratatoskr.handle.forward/1", signed)?;
            if f.handle != handle.as_str() || f.issued_at > now || now >= f.until
                || f.until.checked_since(f.issued_at).is_none_or(|d| d > rtk_types::DurationMs::from_days(90))
                || normalize_handle(&format!("forward@{}", f.org)).is_err()
                || !entry.attributes.iter().any(|a| matches!(a, rtk_kt::KtAttribute::HandleForward { handle, target, consent_digest } if *handle == f.handle && *target == f.successor && *consent_digest == digest))
                || !entry.attributes.iter().any(|a| matches!(a, rtk_kt::KtAttribute::Handle(h) if h.handle == f.handle && h.forward_until == Some(f.until))) {
                return Err(retired());
            }
            Ok(ResolvedHandle {
                display: format!("{} → {}", handle.as_str(), f.org),
                principal: f.successor,
                forwarded: true,
            })
        }
        Err(e) => Err(e.into()),
    }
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
