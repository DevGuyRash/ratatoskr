//! F2 capability floors and construction/attestation decisions. Platform classification,
//! issuer inspection and ceremony verification are input evidence, not repeated here.
use crate::{Error, Result};
use rtk_types::{CustodianClass, EnforcementClass, Outcome, SecretKind, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CarryMode {
    S1,
    S2Bound,
    S2Contained,
    S3,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClassBasis {
    Attested,
    Declared,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KindBasis {
    Corroborated,
    CreatorDeclared,
}
impl KindBasis {
    pub fn observed(corroborated: bool) -> Self {
        if corroborated {
            Self::Corroborated
        } else {
            Self::CreatorDeclared
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Corroborated => "kind: corroborated",
            Self::CreatorDeclared => "kind: creator-declared",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityEvidence {
    pub kind: SecretKind,
    pub recognized_kind: Option<SecretKind>,
    pub policy_decrypts: bool,
    pub policy_mints: bool,
    pub destination_mints: bool,
    pub issuer_scope_mints: bool,
    pub creator_declares_minting: bool,
    pub production: bool,
}
impl CapabilityEvidence {
    pub fn validate_kind(&self) -> Result<KindBasis> {
        if self.recognized_kind.is_some_and(|k| k != self.kind) {
            return Err(Error::denied(
                "declared kind contradicts recognizable format",
            ));
        }
        Ok(KindBasis::observed(self.recognized_kind.is_some()))
    }
    /// Merge independent observations from the custodian's reviewed adapter/issuer registry.
    /// An owner-signed declaration can add a floor, never suppress observed capability.
    pub fn with_observed(&self, observed: &Self) -> Result<Self> {
        let mut e = self.clone();
        if let Some(kind) = observed.recognized_kind {
            if kind != e.kind {
                return Err(Error::denied("recognized format contradicts declared kind"));
            }
            e.recognized_kind = Some(kind);
        }
        e.policy_decrypts |= observed.policy_decrypts;
        e.policy_mints |= observed.policy_mints;
        e.destination_mints |= observed.destination_mints;
        e.issuer_scope_mints |= observed.issuer_scope_mints;
        e.creator_declares_minting |= observed.creator_declares_minting;
        e.production |= observed.production;
        Ok(e)
    }
    pub fn hard_floor(&self) -> bool {
        self.kind == SecretKind::DecryptionKey
            || self.policy_decrypts
            || self.policy_mints
            || self.destination_mints
            || self.issuer_scope_mints
            || self.creator_declares_minting
    }
    pub fn floor(&self, signed_same_host_ack: bool) -> CustodianClass {
        if self.hard_floor()
            || (!signed_same_host_ack
                && (self.production
                    || matches!(
                        self.kind,
                        SecretKind::SigningKey | SecretKind::SshKey | SecretKind::Certificate
                    )))
        {
            CustodianClass::Sc1
        } else {
            CustodianClass::Sc2
        }
    }
}

/// Facts verified against the signed conformance statement, KT key binding and platform
/// construction table. An unlisted construction can never earn its asserted class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conformance {
    pub claimed: CustodianClass,
    pub signed_build_statement: bool,
    pub kt_digest_bound: bool,
    pub every_construction_listed: bool,
    pub reproducible_harness_pass: bool,
    pub pinned_vendor_attestation: bool,
    pub key_build_binding: bool,
    pub attested_until: Option<Timestamp>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Custody {
    pub class: CustodianClass,
    pub basis: ClassBasis,
}
impl Conformance {
    pub fn evaluate(&self, now: Timestamp) -> Custody {
        let class = if !self.signed_build_statement
            || !self.kt_digest_bound
            || !self.reproducible_harness_pass
        {
            CustodianClass::Sc3
        } else if !self.every_construction_listed {
            match self.claimed {
                CustodianClass::Sc1 => CustodianClass::Sc2,
                _ => CustodianClass::Sc3,
            }
        } else {
            self.claimed
        };
        let basis = if self.pinned_vendor_attestation
            && self.key_build_binding
            && self.attested_until.is_some_and(|e| now < e)
        {
            ClassBasis::Attested
        } else {
            ClassBasis::Declared
        };
        Custody { class, basis }
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct RecipientPath {
    pub mode: CarryMode,
    pub agent: bool,
    pub enforcement: EnforcementClass,
    pub custody: Custody,
    pub veiled: bool,
    pub signed_same_host_ack: bool,
    pub require_attested: bool,
}
pub fn check_recipient(evidence: &CapabilityEvidence, path: RecipientPath) -> Result<()> {
    evidence.validate_kind()?;
    if path.mode == CarryMode::S1 {
        return Ok(());
    }
    if path.require_attested && path.custody.basis != ClassBasis::Attested {
        return Err(Outcome::UnsupportedForRecipient.into());
    }
    if evidence.hard_floor()
        && (path.veiled
            || path.mode == CarryMode::S2Contained
            || path.mode == CarryMode::S3 && path.agent)
    {
        return Err(Error::denied("SC-1 capability permits only bound use"));
    }
    if path.mode == CarryMode::S3 {
        // F2 floors follow the custodian that can open the envelope, including a
        // human-readable envelope for a key or production credential.
        if evidence.floor(false) == CustodianClass::Sc1
            && path.custody.class > evidence.floor(path.signed_same_host_ack)
        {
            return Err(Outcome::UnsupportedForRecipient.into());
        }
        return Ok(());
    }
    if path.veiled && evidence.floor(false) == CustodianClass::Sc1 && !path.signed_same_host_ack {
        return Err(Outcome::UnsupportedForRecipient.into());
    }
    if path.enforcement == EnforcementClass::X0
        || path.custody.class == CustodianClass::Sc3
        || path.custody.class > evidence.floor(path.signed_same_host_ack)
    {
        return Err(Outcome::UnsupportedForRecipient.into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CryptoOutput {
    PublicSignature,
    AttachedSignature,
    Mac,
    Otp,
    Decryption,
    PublicDecryption,
    LocalDevicePin,
    UnwrapPassphrase,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum OutputDisposition {
    ReturnPublic,
    AttachAtGate,
    CustodianOnly,
}
pub fn crypto_output(tier: crate::ledger::Tier, output: CryptoOutput) -> OutputDisposition {
    match output {
        CryptoOutput::LocalDevicePin | CryptoOutput::UnwrapPassphrase => {
            OutputDisposition::CustodianOnly
        }
        CryptoOutput::PublicSignature | CryptoOutput::PublicDecryption
            if tier != crate::ledger::Tier::L =>
        {
            OutputDisposition::ReturnPublic
        }
        _ => OutputDisposition::AttachAtGate,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecryptionFormat {
    Age,
    Hpke,
    OpenPgp { integrity_protected: bool },
}
/// The same error covers invalid format, integrity failure and rejected provenance.
pub fn check_decryption(
    format: DecryptionFormat,
    authenticated: bool,
    provenance_allowed: bool,
) -> Result<()> {
    if !authenticated
        || !provenance_allowed
        || format
            == (DecryptionFormat::OpenPgp {
                integrity_protected: false,
            })
    {
        return Err(Outcome::DecryptFailed.into());
    }
    Ok(())
}

/// A recipient must qualify for every clause before the value is sealed or opened (§25 F2).
pub fn check_s2(
    policy: &crate::policy::UsePolicy,
    evidence: &CapabilityEvidence,
    agent: bool,
    enforcement: EnforcementClass,
    custody: Custody,
) -> Result<()> {
    use rtk_types::{MraClass, UseClass};
    for clause in &policy.uses {
        check_recipient(
            evidence,
            RecipientPath {
                mode: if clause.class == UseClass::Mediated(MraClass::Mra4) {
                    CarryMode::S2Contained
                } else {
                    CarryMode::S2Bound
                },
                agent,
                enforcement,
                custody,
                veiled: clause.class == UseClass::Veiled,
                signed_same_host_ack: policy.acknowledgments.same_host_custody,
                require_attested: policy.require_attested,
            },
        )?;
    }
    Ok(())
}
