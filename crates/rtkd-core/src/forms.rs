//! Handle-only launch contracts for §7.11. These are plans, not authorization receipts. The
//! custodian must validate policy, ceremony, passport and journaling before attaching its gate.
use crate::{Error, Result, sandbox::SandboxRequest};
use rtk_types::{MraClass, SecretHandleId, UseClass};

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
    /// Validate the mount before any process starts. The variable's per-run placeholder is the
    /// custodian's: its egress proxy mints one for each run, substitutes only that one and
    /// scrubs it. This does not bypass D4: the custodian must authorize a ceremony reveal,
    /// reject high-value/F2 secrets, pin the origin, audit and scrub.
    pub fn new(
        handle: SecretHandleId,
        origin: &str,
        variable: &str,
        sandbox: SandboxRequest,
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
        check_variable(variable)?;
        sandbox.validate_content()?;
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
/// A mount's environment variable name: a portable shell identifier.
pub fn check_variable(variable: &str) -> Result<()> {
    if variable.is_empty()
        || variable.len() > 128
        || !variable
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || variable.as_bytes()[0].is_ascii_digit()
    {
        return Err(Error::malformed("placeholder environment name"));
    }
    Ok(())
}
/// A Linux X2 namespace sandbox is not a T-CELL hardware-virtualized L cell. Veiled programs
/// run only in the custodian's own KVM cells (`rtk run --secret NAME=<handle>@veiled`); the
/// namespace sandbox refuses before accepting a launch plan or value delivery for one.
pub fn require_veiled_launch_support() -> Result<()> {
    Err(Error::absent(
        "the namespace sandbox is not a T-CELL cell; veiled execution runs in the custodian",
    ))
}
