//! Franked reports: accountability, never prevention (§9.4). No reporting API holds an epoch
//! secret or decrypts a secret envelope. Every adjacent report must verify independently.
use crate::{
    Error,
    integrity::{DeviceRoster, verify_sender},
};
use rtk_crypto::{
    BrokerFrankingKey, ContentCommitment, FrankingContext, FrankingKey, FrankingTag, VerifyingKey,
};
use rtk_proto::{FRANKING_VERSION, SealedBody, SignedAnnotation, SignedHeader};
use rtk_types::{DeviceId, EvidenceStatus, MessageRef, Outcome, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const REPORTING_EVIDENCE: EvidenceStatus = EvidenceStatus::Unreviewed;
pub const REPORTING_LABEL: &str = "accountability, not prevention; unreviewed";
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
    /// Explicit disclosure encoding, in a zeroizing buffer. Five canonical RCE byte strings:
    /// version, plaintext, opening, signed header, signed annotation. No secret type implements serde.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let header = rtk_codec::to_vec(&self.header)?;
        let annotation = rtk_codec::to_vec(&self.annotation)?;
        // Each RCE length prefix is at most ten bytes. Allocate before copying any secret,
        // so growth cannot leave plaintext/opening copies in freed allocations.
        let capacity = self
            .plaintext
            .len()
            .checked_add(FRANKING_VERSION.len() + 32 + 50)
            .and_then(|n| n.checked_add(header.len()))
            .and_then(|n| n.checked_add(annotation.len()))
            .ok_or(Error::Invalid("report too large"))?;
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        rtk_codec::write_bytes(&mut out, FRANKING_VERSION.as_bytes());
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
        if rtk_codec::read_bytes(&mut rest)? != FRANKING_VERSION.as_bytes() {
            return Err(Error::Invalid("report version"));
        }
        let plaintext = rtk_codec::read_bytes(&mut rest)?;
        let opening = rtk_codec::read_bytes(&mut rest)?;
        let header = rtk_codec::read_bytes(&mut rest)?;
        let annotation = rtk_codec::read_bytes(&mut rest)?;
        if !rest.is_empty() || opening.len() != 32 {
            return Err(Error::Invalid("report framing"));
        }
        let limits = crate::DECODE_LIMITS;
        let header = rtk_codec::from_slice_with_limits(header, limits)?;
        let annotation = rtk_codec::from_slice_with_limits(annotation, limits)?;
        let key = FrankingKey::from_bytes(
            opening
                .try_into()
                .map_err(|_| Error::Invalid("opening length"))?,
        );
        Self::from_parts(Zeroizing::new(plaintext.to_vec()), key, header, annotation)
    }
    /// The exact opening includes all file keys, even for expired uses (§9.4).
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

/// The checks of a moderator the broker's operator runs (§9.4): it holds the franking key, so it
/// computes the broker's tag again. Any other moderator uses [`verify_signed_report`].
pub fn verify_report(
    report: &FrankedReport,
    devices: &DeviceRoster,
    broker_signing_key: &VerifyingKey,
    broker_franking_key: &BrokerFrankingKey,
) -> Result<VerifiedReport, Error> {
    let verified = verify_signed_report(report, devices, broker_signing_key)?;
    check_tag(&report.header, &report.annotation, broker_franking_key)?;
    Ok(verified)
}

/// Recompute the MAC after authenticating the signed header and annotation.
pub fn check_tag(
    header: &SignedHeader,
    annotation: &SignedAnnotation,
    broker_franking_key: &BrokerFrankingKey,
) -> Result<(), Error> {
    let h = &header.statement;
    let a = &annotation.statement;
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
    Ok(())
}

/// The checks of a moderator without the franking key (§9.4). The tag is a MAC only the broker can
/// compute again, so its authenticity rests on the broker's signature over the annotation that
/// carries it, which names the same header, epoch and position: it shows, as the tag does, that
/// the broker accepted this commitment from this sender.
pub fn verify_signed_report(
    report: &FrankedReport,
    devices: &DeviceRoster,
    broker_signing_key: &VerifyingKey,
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
    Ok(VerifiedReport {
        message: a.message_ref(),
        sender: h.sender_device,
        evidence: REPORTING_EVIDENCE,
    })
}

/// Endpoint reportability. Persist this with the message. The store/SDK owns journal
/// durability: pass records loaded from its committed rows, and commit preservation before
/// retaining the copy. Signatures and object/path bindings are checked here, never booleans.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Reportability {
    target: MessageRef,
    principal: rtk_types::PrincipalId,
    burned: bool,
    preserved: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeratorOperator {
    Independent,
    Host,
}

/// Current reporting/recipient declaration and label supplied by rtk-policy/rtk-labels.
pub struct ReportPolicy {
    pub enabled: bool,
    pub moderator: Option<ModeratorOperator>,
    pub label: rtk_types::ConfidentialityLabel,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportDisclosure {
    pub target: MessageRef,
    pub declassification: bool,
    pub host_exposure_mark: bool,
}
impl Reportability {
    pub fn new(target: MessageRef, principal: rtk_types::PrincipalId) -> Self {
        Self {
            target,
            principal,
            burned: false,
            preserved: false,
        }
    }
    pub fn burn(&mut self, tombstone: &crate::integrity::VerifiedTombstone) -> Result<(), Error> {
        if tombstone.target()? != self.target {
            return Err(Error::Refused(Outcome::TargetMismatch));
        }
        if tombstone.scope() == crate::policy::BurnScope::Global
            || tombstone.principal() == Some(self.principal)
        {
            self.burned = true;
        }
        Ok(())
    }
    /// Keep the message reportable after it burns: a declassification under the `report` right
    /// (§9.4). The journaled intent of the report being sealed is its durable record.
    pub fn preserve(
        &mut self,
        report_right: Result<(), Outcome>,
        policy: &ReportPolicy,
        disclosure: Option<&rtk_proto::Signed<rtk_proto::DisclosureIntent>>,
        devices: &DeviceRoster,
    ) -> Result<ReportDisclosure, Error> {
        if !policy.enabled {
            return Err(Error::ReportingDisabled);
        }
        if self.burned {
            return Err(Error::Refused(Outcome::TargetBurned));
        }
        report_right.map_err(Error::Refused)?;
        let mut preserved = self.clone();
        preserved.preserved = true;
        let disclosure = preserved.check(
            policy,
            disclosure,
            devices,
            rtk_proto::DisclosurePath::ReportPreserve,
        )?;
        *self = preserved;
        Ok(disclosure)
    }
    /// Every successful report is a ledgered disclosure. The signed intent must already be
    /// durable in the rtk-store evidence journal before the SDK sends any report bytes.
    pub fn authorize(
        &self,
        policy: &ReportPolicy,
        disclosure: Option<&rtk_proto::Signed<rtk_proto::DisclosureIntent>>,
        devices: &DeviceRoster,
    ) -> Result<ReportDisclosure, Error> {
        self.check(
            policy,
            disclosure,
            devices,
            rtk_proto::DisclosurePath::Report,
        )
    }
    fn check(
        &self,
        policy: &ReportPolicy,
        disclosure: Option<&rtk_proto::Signed<rtk_proto::DisclosureIntent>>,
        devices: &DeviceRoster,
        path: rtk_proto::DisclosurePath,
    ) -> Result<ReportDisclosure, Error> {
        if !policy.enabled {
            return Err(Error::ReportingDisabled);
        }
        if self.burned && !self.preserved {
            return Err(Error::Refused(Outcome::TargetBurned));
        }
        let moderator = policy
            .moderator
            .ok_or(Error::Refused(Outcome::PolicyDenied))?;
        if moderator == ModeratorOperator::Host
            && policy.label == rtk_types::ConfidentialityLabel::HostConfidential
        {
            return Err(crate::error::prohibited(&crate::error::PC_05));
        }
        let signed = disclosure.ok_or(Error::Refused(Outcome::JournalUnavailable))?;
        let actor = crate::integrity::holder(devices, signed.statement.actor, |key| {
            signed.verify(key).is_ok()
        })
        .ok_or(Error::Unverifiable("disclosure actor missing"))?;
        let intent = signed.verify(&actor.key)?;
        if actor.principal != self.principal {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        let host = moderator == ModeratorOperator::Host;
        if intent.space != self.target.space
            || intent.object != rtk_proto::DisclosedObject::Message(self.target)
            || intent.path != path
            || intent.host_operated != host
        {
            return Err(Error::Refused(Outcome::TargetMismatch));
        }
        Ok(ReportDisclosure {
            target: self.target,
            declassification: self.preserved,
            host_exposure_mark: host,
        })
    }
}
