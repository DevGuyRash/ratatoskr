//! Franked reports: accountability, never prevention (§9.4). No reporting API holds an epoch
//! secret or decrypts a secret envelope. Every adjacent report must verify independently.
use crate::{
    Error,
    integrity::{DeviceRoster, verify_sender},
};
use rtk_crypto::{
    BrokerFrankingKey, ContentCommitment, FrankingContext, FrankingKey, FrankingTag, VerifyingKey,
};
use rtk_proto::{SealedBody, SignedAnnotation, SignedHeader};
use rtk_types::{DeviceId, EvidenceStatus, MessageRef, Outcome, Seq, SpaceId, Timestamp};
use zeroize::Zeroizing;

pub const REPORTING_EVIDENCE: EvidenceStatus = EvidenceStatus::Unreviewed;
pub const REPORTING_LABEL: &str = "accountability, not prevention; unreviewed";
pub const REPORTING_DISABLED_LABEL: &str = "reporting disabled; no reporting accountability";
pub const REPORTING_LIMITS: &str = "Reporting cannot reverse a spend, retract a leak, or refund a wake. The moderator sees only what is reported; context may be omitted. A reported message is non-deniable to the moderator.";

/// What the broker persists, containing no content or opening key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrankingRecord {
    pub commitment: ContentCommitment,
    pub sender: DeviceId,
    pub space: SpaceId,
    pub epoch: u64,
    pub seq: Seq,
    pub at: Timestamp,
    pub tag: FrankingTag,
}

pub fn frank_at_broker(
    header: &SignedHeader,
    devices: &DeviceRoster,
    epoch: u64,
    seq: Seq,
    now: Timestamp,
    key: &BrokerFrankingKey,
) -> Result<FrankingRecord, Error> {
    verify_sender(header, devices)?;
    if seq.0 == 0 {
        return Err(Error::Invalid("unsequenced franking record"));
    }
    let h = &header.statement;
    let context = FrankingContext {
        sender: h.sender_device,
        space: h.space,
        epoch,
        seq,
    };
    Ok(FrankingRecord {
        commitment: h.content_commitment,
        sender: h.sender_device,
        space: h.space,
        epoch,
        seq,
        at: now,
        tag: rtk_crypto::broker_tag(key, &h.content_commitment, &context),
    })
}

/// Sensitive content and opening material: zeroizing, intentionally no Debug/Display/Serialize.
/// Transport drivers encode these only into the explicitly authorized moderator disclosure.
pub struct FrankedReport {
    plaintext: Zeroizing<Vec<u8>>,
    opening: FrankingKey,
    header: SignedHeader,
    annotation: SignedAnnotation,
}
impl FrankedReport {
    /// Uses the tier-0 canonical unpadded body encoding, the same bytes the sender commits.
    /// A secret payload contains a handle, policy and opaque custodian ciphertext, never the
    /// value; this function does not obtain the custodian keys or an MLS epoch secret.
    pub fn from_body(
        body: SealedBody,
        header: SignedHeader,
        annotation: SignedAnnotation,
    ) -> Result<Self, Error> {
        Self::from_parts(body.encode()?, body.franking_key, header, annotation)
    }
    /// Incoming moderator transport supplies bounded plaintext and the opening explicitly.
    /// This path also permits reporting malformed messages and dishonest headers.
    pub fn from_parts(
        plaintext: Zeroizing<Vec<u8>>,
        opening: FrankingKey,
        header: SignedHeader,
        annotation: SignedAnnotation,
    ) -> Result<Self, Error> {
        if plaintext.len() > rtk_proto::MAX_FRAME_LEN {
            return Err(Error::Invalid("report too large"));
        }
        Ok(Self {
            plaintext,
            opening,
            header,
            annotation,
        })
    }
    /// Explicit disclosure encoding, in a zeroizing buffer. Four canonical RCE byte strings:
    /// plaintext, opening, signed header, signed annotation. No secret type implements serde.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let header = rtk_codec::to_vec(&self.header)?;
        let annotation = rtk_codec::to_vec(&self.annotation)?;
        // Each RCE length prefix is at most ten bytes. Allocate before copying any secret,
        // so growth cannot leave plaintext/opening copies in freed allocations.
        let capacity = self
            .plaintext
            .len()
            .checked_add(32 + 40)
            .and_then(|n| n.checked_add(header.len()))
            .and_then(|n| n.checked_add(annotation.len()))
            .ok_or(Error::Invalid("report too large"))?;
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        rtk_codec::write_bytes(&mut out, &self.plaintext);
        rtk_codec::write_bytes(&mut out, self.opening.expose_secret());
        rtk_codec::write_bytes(&mut out, &header);
        rtk_codec::write_bytes(&mut out, &annotation);
        if out.len() > rtk_proto::MAX_FRAME_LEN {
            return Err(Error::Invalid("report too large"));
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > rtk_proto::MAX_FRAME_LEN {
            return Err(Error::Invalid("report too large"));
        }
        let mut rest = bytes;
        let plaintext = rtk_codec::read_bytes(&mut rest)?;
        let opening = rtk_codec::read_bytes(&mut rest)?;
        let header = rtk_codec::read_bytes(&mut rest)?;
        let annotation = rtk_codec::read_bytes(&mut rest)?;
        if !rest.is_empty() || opening.len() != 32 {
            return Err(Error::Invalid("report framing"));
        }
        let limits = rtk_codec::Limits {
            max_size: rtk_proto::MAX_FRAME_LEN,
            max_depth: 32,
            max_seq_len: 65_536,
        };
        let header = rtk_codec::from_slice_with_limits(header, limits)?;
        let annotation = rtk_codec::from_slice_with_limits(annotation, limits)?;
        let key = FrankingKey::from_bytes(
            opening
                .try_into()
                .map_err(|_| Error::Invalid("opening length"))?,
        );
        Self::from_parts(Zeroizing::new(plaintext.to_vec()), key, header, annotation)
    }
    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }
    pub fn header(&self) -> &SignedHeader {
        &self.header
    }
    pub fn annotation(&self) -> &SignedAnnotation {
        &self.annotation
    }
    pub fn opening(&self) -> &FrankingKey {
        &self.opening
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReport {
    pub message: MessageRef,
    pub sender: DeviceId,
    pub evidence: EvidenceStatus,
}

pub fn verify_report(
    report: &FrankedReport,
    devices: &DeviceRoster,
    broker_signing_key: &VerifyingKey,
    broker_franking_key: &BrokerFrankingKey,
) -> Result<VerifiedReport, Error> {
    let h = verify_sender(&report.header, devices)?;
    let a = report.annotation.verify(broker_signing_key)?;
    // A reporter can mix unrelated valid records. This is a bad report, not authenticated
    // evidence of a space fork; it must never trigger the contradicted-space response.
    if a.space != h.space || a.seq.0 == 0 || a.header_digest != report.header.digest()? {
        return Err(Error::Refused(Outcome::SignatureInvalid));
    }
    rtk_crypto::verify_opening(
        &h.content_commitment,
        &report.opening,
        &h.commitment_input()?,
        &report.plaintext,
    )?;
    rtk_crypto::verify_broker_tag(
        broker_franking_key,
        &h.content_commitment,
        &FrankingContext {
            sender: h.sender_device,
            space: h.space,
            epoch: a.epoch,
            seq: a.seq,
        },
        &a.franking_tag,
    )?;
    Ok(VerifiedReport {
        message: a.message_ref(),
        sender: h.sender_device,
        evidence: REPORTING_EVIDENCE,
    })
}

/// Endpoint reportability, stored with the message. Preservation is a declassification
/// under `report`, recorded in the audit and disclosure ledger before making a durable copy.
#[derive(Clone, Debug)]
pub struct Reportability {
    target: MessageRef,
    burned: bool,
    preserved: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportDisclosure {
    pub target: MessageRef,
    pub ledger_required: bool,
    pub declassification: bool,
    pub host_exposure_mark: bool,
}
impl Reportability {
    pub fn new(target: MessageRef) -> Self {
        Self {
            target,
            burned: false,
            preserved: false,
        }
    }
    pub fn burn(&mut self) {
        self.burned = true;
    }
    pub fn preserve(
        &mut self,
        report_right: bool,
        reporting_enabled: bool,
        preservation_record_durable: bool,
    ) -> Result<ReportDisclosure, Error> {
        if !reporting_enabled {
            return Err(Error::ReportingDisabled);
        }
        if self.burned {
            return Err(Error::Refused(Outcome::TargetBurned));
        }
        if !report_right {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        if !preservation_record_durable {
            return Err(Error::Refused(Outcome::JournalUnavailable));
        }
        self.preserved = true;
        Ok(ReportDisclosure {
            target: self.target,
            ledger_required: true,
            declassification: true,
            host_exposure_mark: false,
        })
    }
    pub fn authorize(
        &self,
        reporting_enabled: bool,
        moderator_declared: bool,
        host_operated: bool,
        host_confidential: bool,
        disclosure_intent_durable: bool,
    ) -> Result<ReportDisclosure, Error> {
        if !reporting_enabled {
            return Err(Error::ReportingDisabled);
        }
        if self.burned && !self.preserved {
            return Err(Error::Refused(Outcome::TargetBurned));
        }
        if !moderator_declared || (host_operated && host_confidential) {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        if !disclosure_intent_durable {
            return Err(Error::Refused(Outcome::JournalUnavailable));
        }
        Ok(ReportDisclosure {
            target: self.target,
            ledger_required: true,
            declassification: self.preserved,
            host_exposure_mark: host_operated,
        })
    }
}
