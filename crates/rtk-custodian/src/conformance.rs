//! The custodian conformance statement (§25 F2, DEC-F2): filled in for this exact build digest,
//! listing the declared constructions, the class they earn on this platform and its basis.
//! A class is earned only when every declared construction matches a §17.5 row and passed the
//! §21.2 harness reproducibly from this build; an unlisted construction reports the next lower
//! class. The basis is `attested` only while a current attestation, verified against a pinned
//! vendor root, binds the deployed custodian key to this build's measured code or to
//! non-extractable hardware; otherwise `declared`. The statement's digest is what the
//! endpoint binds into the custodian key's KT entry.
use crate::custodian::Custodian;
use crate::error::Result;
use rtk_crypto::{KeyClass, StatementClass, X25519Public};
use rtk_proto::Signed;
use rtk_secrets::custody::{ClassBasis, Conformance};
use rtk_types::{CustodianClass, Timestamp};
use serde::{Deserialize, Serialize};

/// The conformance statement template version this build fills in.
pub const TEMPLATE_VERSION: u32 = 1;

/// §17.5 "Linux, user install": the custodian runs as its agents' own user, outside the namespaces
/// in which the launcher holds each of them.
pub const CONFINEMENT: &str = "linux-userns-landlock-seccomp";

/// What the build and platform classifier supply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceInput {
    /// Fixed issuance time of the document published to KT. Persist with the
    /// deployment's build/construction record; changing it requires a new KT binding.
    pub issued_at: Timestamp,
    /// The verified construction facts (`rtk_secrets::custody::Conformance`).
    pub facts: Conformance,
    /// The exact build digest of the running custodian.
    pub build_digest: [u8; 32],
    /// The declared constructions, each named as its §17.5 row.
    pub constructions: Vec<String>,
}

impl ConformanceInput {
    /// Whether the class is stated toward confined agents only (§17.5 "Linux, user install"). It then
    /// holds in their isolated cells, and nowhere else in this custodian.
    pub(crate) fn toward_confined_only(&self) -> bool {
        self.constructions == [CONFINEMENT]
    }
}

/// The signed conformance statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceStatement {
    /// The template version.
    pub template: u32,
    /// The build it describes.
    pub build_digest: [u8; 32],
    /// The custodian key it is bound to.
    pub custodian_key: X25519Public,
    /// The declared constructions.
    pub constructions: Vec<String>,
    /// The class claimed.
    pub claimed: CustodianClass,
    /// The class these constructions earn once this statement's digest is in the custodian key's
    /// KT entry (§25 F2). A statement cannot say that of itself, because the digest covers it:
    /// until then the custodian works at SC-3. Evaluate current attestation separately.
    pub earned_once_published: CustodianClass,
    /// `attested` (true) or `declared` (false).
    pub attested: bool,
    /// When the attested basis lapses, if attested.
    pub attested_until: Option<Timestamp>,
    /// When the statement was made.
    pub at: Timestamp,
    /// The hardware counter this custodian is bound to (§25 A3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counter: Option<crate::counter::CounterRecord>,
}

impl rtk_proto::Statement for ConformanceStatement {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.custodian.conformance", KeyClass::Device)
    }
}

impl ConformanceStatement {
    /// The digest bound into the custodian key's KT entry.
    pub fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.custodian.conformance",
            self,
        )?)
    }
}

impl Custodian {
    /// This custodian's word that no agent reaches the session of the person who decides on its
    /// installation (§12.9, §25 B3). The caller read that in the receipt of the installation.
    pub fn agents_apart(&self) -> Result<Signed<rtk_identity::AgentsApart>> {
        Ok(Signed::sign(
            rtk_identity::AgentsApart {
                custodian: self.inner.keys.custodian_key(),
            },
            self.inner.keys.device(),
        )?)
    }

    /// Reproduce the published document, including its fixed issuance time. Current
    /// custody is evaluated separately by `custody()` using the clock and expiry.
    pub fn conformance_statement(
        &self,
        input: &ConformanceInput,
    ) -> Result<Signed<ConformanceStatement>> {
        let now = input.issued_at;
        let custody = input.facts.evaluate(now);
        Ok(Signed::sign(
            ConformanceStatement {
                template: TEMPLATE_VERSION,
                build_digest: input.build_digest,
                custodian_key: self.inner.keys.custodian_key(),
                constructions: input.constructions.clone(),
                claimed: input.facts.claimed,
                earned_once_published: custody.class,
                attested: custody.basis == ClassBasis::Attested,
                attested_until: (custody.basis == ClassBasis::Attested)
                    .then_some(input.facts.attested_until)
                    .flatten(),
                at: now,
                counter: self
                    .inner
                    .counter
                    .as_ref()
                    .map(|counter| counter.record().clone()),
            },
            self.inner.keys.device(),
        )?)
    }
}
