//! Handle-only launch contracts for §7.11. These are plans, not authorization receipts. The
//! custodian must validate policy, ceremony, passport and journaling before attaching its gate.
use crate::{Error, Result, sandbox::SandboxRequest};
use rand_core::CryptoRngCore;
use rtk_types::{MraClass, SecretHandleId, UseClass};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueDelivery {
    Environment,
    File,
    Stdin,
}
#[derive(Debug)]
pub struct PassThroughPlan {
    pub handle: SecretHandleId,
    pub origin: url::Url,
    pub sandbox: SandboxRequest,
    pub class: UseClass,
    pub label: &'static str,
    pub requires_creator_ceremony: bool,
}
impl PassThroughPlan {
    /// The tool gets a fresh per-run placeholder. This does not bypass D4: the custodian must
    /// authorize a ceremony reveal, reject high-value/F2 secrets, pin the origin, audit and scrub.
    pub fn new(
        handle: SecretHandleId,
        origin: &str,
        variable: &str,
        mut sandbox: SandboxRequest,
        rng: &mut dyn CryptoRngCore,
    ) -> Result<Self> {
        let origin =
            url::Url::parse(origin).map_err(|_| Error::malformed("pass-through origin"))?;
        if origin.scheme() != "https"
            || origin.host_str().is_none()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.username().is_empty()
            || origin.password().is_some()
        {
            return Err(Error::denied("exact HTTPS origin required"));
        }
        if variable.is_empty()
            || variable.len() > 128
            || !variable
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || variable.as_bytes()[0].is_ascii_digit()
        {
            return Err(Error::malformed("placeholder environment name"));
        }
        let mut random = [0; 32];
        rng.try_fill_bytes(&mut random)
            .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "placeholder entropy"))?;
        use std::fmt::Write;
        let mut placeholder = String::from("rtk-placeholder-");
        for b in random {
            let _ = write!(placeholder, "{b:02x}");
        }
        sandbox.environment.insert(variable.into(), placeholder);
        sandbox.validate()?;
        Ok(Self {
            handle,
            origin,
            sandbox,
            class: UseClass::Mediated(MraClass::Mra4),
            label: rtk_types::REVEAL_EQUIVALENT_LABEL,
            requires_creator_ceremony: true,
        })
    }
}
#[derive(Clone, Debug)]
pub struct VeiledPlan {
    pub handle: SecretHandleId,
    pub executable_digest: [u8; 32],
    pub delivery: ValueDelivery,
}
impl VeiledPlan {
    pub const fn label(&self) -> &'static str {
        "veiled: hardware-virtualized, no egress or persistent writes; releases through custodian declassifier"
    }
    /// A Linux X2 namespace sandbox is not a T-CELL hardware-virtualized L cell. This build has
    /// no hypervisor backend and must refuse before value delivery, on every host.
    pub fn require_launch_support(&self) -> Result<()> {
        Err(Error::absent(
            "T-CELL hardware-virtualized veiled execution is not built",
        ))
    }
}
