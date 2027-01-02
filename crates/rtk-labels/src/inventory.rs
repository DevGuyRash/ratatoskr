//! MLS leaves and signed, sealed member declarations (§7.5). Signatures authenticate the
//! statement's issuer, never the truth of its plaintext-path claims.
use crate::{Epoch, Error};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey, sha256};
use rtk_proto::{BridgeMode, DeviceCertificate, Signed, Statement};
use rtk_types::{
    CustodianClass, DelegateClass, DeviceId, DurationMs, EnforcementClass, Generation,
    OperatingParty, OrgId, Outcome, PrincipalId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Whether an inventory field is safe to display and within its byte limit.
pub fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.chars().all(|ch| !forbidden_text_char(ch))
}

fn forbidden_text_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061c}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{200e}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn escaped_text(value: &str) -> String {
    value
        .chars()
        .map(|ch| if forbidden_text_char(ch) { '�' } else { ch })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DestinationId(pub [u8; 16]);

/// Endpoint-local is a placement in the member's trust domain, not a hosting claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Placement {
    EndpointLocal,
    Service {
        operator: Option<OperatingParty>,
        infrastructure: Option<OperatingParty>,
    },
}
impl Placement {
    /// Missing declarations fail closed. The driver includes controlled parties in `host`.
    pub fn host_operated(&self, host: &BTreeSet<OperatingParty>) -> bool {
        match self {
            Self::EndpointLocal => false,
            Self::Service {
                operator,
                infrastructure,
            } => {
                operator.is_none()
                    || operator.as_ref().is_some_and(|p| host.contains(p))
                    || infrastructure.as_ref().is_some_and(|p| host.contains(p))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DestinationKind {
    ModelProvider {
        fallback: bool,
        speech_or_realtime: bool,
    },
    CredentialProxy,
    SecretCustodian {
        class: CustodianClass,
    },
    /// The service or process a secret use reaches, distinct from its custodian (§2 P2).
    SecretUseDestination,
    PlaintextExtension,
    Delegate {
        class: DelegateClass,
    },
    Gateway,
    FetchService,
    Projection {
        space: SpaceId,
    },
    Bridge {
        mode: BridgeMode,
        platform: String,
    },
    Notify {
        platform: String,
        event_types: BTreeSet<String>,
    },
    Telemetry,
    Moderator,
    Link,
    EgressWebhook,
    IngestRelay,
    Shortener,
    OpaqueServer,
    Archive,
    SearchIndexer,
    Summarizer,
}
/// What providers still see of relay-sealed mail (PRD §17.6).
pub const UNPROTECTED_FIELDS: &str = "envelope and header sender and recipient addresses; Date; message size; outer MIME structure (one encrypted part); Message-ID; In-Reply-To; References; transport path; timing";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    pub id: DestinationId,
    pub name: String,
    pub kind: DestinationKind,
    pub placement: Placement,
}
impl Destination {
    /// Destination IDs are content-addressed so an approved ID cannot be reused for a different
    /// name, kind, operator, or infrastructure.
    pub fn expected_id(&self) -> Result<DestinationId, Error> {
        let bytes = rtk_codec::to_vec(&(&self.name, &self.kind, &self.placement))
            .map_err(|_| Error::invalid("destination identity encoding"))?;
        let digest = sha256(&bytes);
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(DestinationId(id))
    }

    pub fn display_name(&self) -> String {
        match &self.kind {
            DestinationKind::Bridge { mode, platform } => match mode {
                BridgeMode::Mirror => format!(
                    "{} workspace \"{}\" via mirror bridge",
                    escaped_text(platform),
                    escaped_text(&self.name)
                ),
                BridgeMode::RelaySealed if platform.eq_ignore_ascii_case("matrix") => format!(
                    "Matrix \"{}\" via relay-sealed bridge. {}",
                    escaped_text(&self.name),
                    crate::guarantees::MATRIX_RELAY_LABEL
                ),
                // Whoever joins later has only the label to read this in (PRD §17.6).
                BridgeMode::RelaySealed => format!(
                    "{} \"{}\" via relay-sealed bridge, whose mail providers see {UNPROTECTED_FIELDS}",
                    escaped_text(platform),
                    escaped_text(&self.name)
                ),
                BridgeMode::Notify => format!(
                    "{} \"{}\" via notify bridge",
                    escaped_text(platform),
                    escaped_text(&self.name)
                ),
            },
            DestinationKind::Projection { space } => format!("projection to {space}"),
            DestinationKind::CredentialProxy => {
                format!("org proxy \"{}\"", escaped_text(&self.name))
            }
            DestinationKind::SecretUseDestination => {
                format!("secret-use destination \"{}\"", escaped_text(&self.name))
            }
            DestinationKind::Delegate { class } => {
                format!("{} ({class})", escaped_text(&self.name))
            }
            _ => escaped_text(&self.name),
        }
    }
}

/// One leaf, using the tier-0 certificate rather than a second device identity model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub certificate: DeviceCertificate,
    pub custodian_class: CustodianClass,
    pub admission: AdmissionProvenance,
}

/// The cryptographic membership inventory is deliberately a different value from the
/// plaintext exposure inventory. It is derived from the MLS leaf set and never inferred from
/// declarations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptographicMembershipInventory {
    pub epoch: Epoch,
    pub members: Vec<Member>,
}
impl CryptographicMembershipInventory {
    pub fn new(epoch: Epoch, members: Vec<Member>) -> Self {
        Self { epoch, members }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionProvenance {
    pub admitted_at: Epoch,
    pub path: String,
    host_satisfiable: bool,
    pub enrollment_host_operated: bool,
    reattestations: Vec<Signed<Reattestation>>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reattestation {
    pub space: SpaceId,
    pub device: DeviceId,
    pub inviter: DeviceId,
    pub epoch: Epoch,
    pub out_of_band_verified: bool,
}
impl Statement for Reattestation {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.admission-reattestation", KeyClass::Device)
    }
}
impl AdmissionProvenance {
    pub fn new(
        epoch: Epoch,
        path: String,
        host_independent: bool,
        enrollment_host_operated: bool,
    ) -> Self {
        Self {
            admitted_at: epoch,
            path,
            host_satisfiable: !host_independent,
            enrollment_host_operated,
            reattestations: vec![],
        }
    }
    pub fn host_satisfiable(&self) -> bool {
        self.host_satisfiable && self.reattestations.is_empty()
    }
    pub fn reattestations(&self) -> &[Signed<Reattestation>] {
        &self.reattestations
    }
    /// The identity/policy driver must establish that `key` belongs to `inviter` and has invite.
    pub fn reattest(
        &mut self,
        record: Signed<Reattestation>,
        key: &VerifyingKey,
        has_invite: bool,
        space: SpaceId,
        device: DeviceId,
    ) -> Result<(), Error> {
        let r = record.verify(key).map_err(|e| {
            Error::new(
                rtk_types::HasOutcome::outcome(&e),
                "reattestation signature",
            )
        })?;
        if !has_invite
            || !r.out_of_band_verified
            || r.space != space
            || r.device != device
            || r.epoch < self.admitted_at
            || self
                .reattestations
                .last()
                .is_some_and(|p| p.statement.epoch > r.epoch)
        {
            return Err(Error::new(
                Outcome::NotAdmitted,
                "re-attestation needs invite authority and out-of-band verification of this device",
            ));
        }
        self.reattestations.push(record);
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressDeclaration {
    pub space: SpaceId,
    pub member: PrincipalId,
    pub device: DeviceId,
    pub policy_generation: Generation,
    pub issued_at: Timestamp,
    pub refresh_interval: DurationMs,
    /// Includes all providers, fallbacks, delegates' known services, and every path in §7.5.
    pub destinations: Vec<Destination>,
    pub persists_plaintext_to_disk: bool,
    pub user_backup: bool,
    pub backup_includes_custodian_keys: bool,
    pub unmediated_paths: Vec<String>,
    pub unknown_paths: Vec<String>,
}
impl Statement for EgressDeclaration {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.egress-declaration", KeyClass::Device)
    }
}
impl EgressDeclaration {
    /// What the declaration says, apart from when it was said and under which policy generation.
    /// The device repeats that many times a month (§7.5); what an organization signs stays the same.
    pub fn content_digest(&self) -> Result<[u8; 32], Error> {
        let mut content = Self {
            policy_generation: Generation(0),
            issued_at: Timestamp::UNIX_EPOCH,
            ..self.clone()
        };
        content
            .destinations
            .sort_by_key(|destination| destination.id);
        content.unmediated_paths.sort();
        content.unknown_paths.sort();
        rtk_proto::tagged_digest("ratatoskr.egress-declaration.content", &content)
            .map_err(|_| Error::invalid("declaration digest"))
    }
}
/// An organization's signature under what a device it manages declares (§7.5 "Locally enforced").
/// The device renews its declaration under it for as long as it says the same.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgEgressAttestation {
    /// The org attests that it manages the endpoint's egress policy (§7.5).
    pub org_managed_policy: bool,
    pub org: OrgId,
    /// [`EgressDeclaration::content_digest`], which names the space and the device too.
    pub declaration_digest: [u8; 32],
    pub issued_at: Timestamp,
    pub expires: Timestamp,
}
impl OrgEgressAttestation {
    /// The longest an organization can sign for at once.
    pub const LONGEST: DurationMs = DurationMs::from_days(30);

    pub fn sign_for(
        org: OrgId,
        declaration: &EgressDeclaration,
        now: Timestamp,
        lifetime: DurationMs,
    ) -> Result<Self, Error> {
        if lifetime == DurationMs::ZERO || lifetime > Self::LONGEST {
            return Err(Error::invalid("an organization signs for 1 to 30 days"));
        }
        Ok(Self {
            org_managed_policy: true,
            org,
            declaration_digest: declaration.content_digest()?,
            issued_at: now,
            expires: now.saturating_add(lifetime),
        })
    }
}
/// What a reader checks an organization's signature against.
pub struct OrgEvidence<'a> {
    pub attestation: &'a Signed<OrgEgressAttestation>,
    /// The organization of the declaring member, and its present root.
    pub org: OrgId,
    pub key: &'a VerifyingKey,
    /// What the member's device runs its agents in now, if anybody said.
    pub class: Option<EnforcementClass>,
    pub now: Timestamp,
}
impl OrgEvidence<'_> {
    /// Whether the signature makes `declaration` locally enforced now, or why not.
    pub fn standing(&self, declaration: &EgressDeclaration) -> Result<OrgSignature, Error> {
        let Ok(a) = self.attestation.verify(self.key) else {
            return Ok(OrgSignature::Invalid);
        };
        Ok(
            if a.org != self.org
                || !a.org_managed_policy
                || a.expires > a.issued_at.saturating_add(OrgEgressAttestation::LONGEST)
            {
                OrgSignature::Invalid
            } else if a.declaration_digest != declaration.content_digest()? {
                OrgSignature::OtherContent
            } else if a.expires <= self.now {
                OrgSignature::Expired
            } else if self.class != Some(EnforcementClass::X2) {
                OrgSignature::Unconfined
            } else {
                OrgSignature::Counts
            },
        )
    }
}
/// What an organization's signature under a declaration is worth now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OrgSignature {
    /// It makes the declaration locally enforced.
    Counts,
    /// The member's organization did not sign it with its present key.
    Invalid,
    /// The device declares something else than what was signed.
    OtherContent,
    Expired,
    /// The device does not say that all its agents run confined (X2).
    Unconfined,
}
impl OrgSignature {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Counts => "counts",
            Self::Invalid => "invalid",
            Self::OtherContent => "other-content",
            Self::Expired => "expired",
            Self::Unconfined => "unconfined",
        }
    }
    /// Why the signature does not count, for the room to read.
    pub fn shortfall(self) -> Option<&'static str> {
        match self {
            Self::Counts => None,
            Self::Invalid => Some("it is not from the member's organization as it is now"),
            Self::OtherContent => Some("the device declares something else than what was signed"),
            Self::Expired => Some("it has expired"),
            Self::Unconfined => Some("the device's agents are not known to run confined"),
        }
    }
}
// PRD §4.2 / §22.8: this changed record has an explicit version. RCE defaults cannot
// migrate a signed field layout; legacy records are refused before decoding the payload.
#[derive(Serialize, Deserialize)]
#[serde(remote = "OrgEgressAttestation")]
struct OrgEgressAttestationFieldsV2 {
    org_managed_policy: bool,
    org: OrgId,
    declaration_digest: [u8; 32],
    issued_at: Timestamp,
    expires: Timestamp,
}
#[derive(Serialize)]
struct OrgEgressAttestationRef<'a>(
    #[serde(with = "OrgEgressAttestationFieldsV2")] &'a OrgEgressAttestation,
);
#[derive(Deserialize)]
struct OrgEgressAttestationOwned(
    #[serde(with = "OrgEgressAttestationFieldsV2")] OrgEgressAttestation,
);
impl Serialize for OrgEgressAttestation {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&rtk_codec::RECORD_VERSION)?;
        tuple.serialize_element(&OrgEgressAttestationRef(self))?;
        tuple.end()
    }
}
impl<'de> Deserialize<'de> for OrgEgressAttestation {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct RecordVisitor;
        impl<'de> serde::de::Visitor<'de> for RecordVisitor {
            type Value = OrgEgressAttestation;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a versioned OrgEgressAttestation")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let version: u32 = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record version"))?;
                if version != rtk_codec::RECORD_VERSION {
                    return Err(serde::de::Error::custom(
                        rtk_codec::UNSUPPORTED_RECORD_VERSION,
                    ));
                }
                let value: OrgEgressAttestationOwned = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record payload"))?;
                Ok(value.0)
            }
        }
        deserializer.deserialize_tuple(2, RecordVisitor)
    }
}

impl Statement for OrgEgressAttestation {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.egress-org-attestation", KeyClass::OrgRoot)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EgressAssurance {
    Declared,
    LocallyEnforced,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeclarationFreshness {
    Current,
    Stale,
    Missing,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SequencedDeclaration {
    declaration: Signed<EgressDeclaration>,
    sequence: Seq,
    signature: Option<OrgSignature>,
}
impl SequencedDeclaration {
    /// Call only after the declaration's sealed control message has been sequenced.
    /// The key-to-device binding and optional org's authority come from the identity driver. An
    /// organization's signature that does not count leaves the member's own statement as it is.
    pub fn verify(
        declaration: Signed<EgressDeclaration>,
        key: &VerifyingKey,
        sequence: Seq,
        org: Option<OrgEvidence<'_>>,
    ) -> Result<Self, Error> {
        let d = declaration
            .verify(key)
            .map_err(|_| Error::new(Outcome::SignatureInvalid, "egress declaration"))?;
        if d.refresh_interval == DurationMs::ZERO
            || d.refresh_interval > DurationMs::from_days(30)
            || d.destinations.len() > rtk_types::defaults::MAX_DECLARED_DESTINATIONS
            || d.unmediated_paths.len() > 64
            || d.unknown_paths.len() > 64
            || d.destinations
                .iter()
                .map(|d| d.id)
                .collect::<BTreeSet<_>>()
                .len()
                != d.destinations.len()
        {
            return Err(Error::invalid(
                "declaration limits or duplicate destination",
            ));
        }
        for destination in &d.destinations {
            if destination.expected_id()? != destination.id || !valid_text(&destination.name, 256) {
                return Err(Error::invalid("destination identity or name is invalid"));
            }
            match &destination.kind {
                DestinationKind::Bridge { platform, .. }
                | DestinationKind::Notify { platform, .. }
                    if !valid_text(platform, 128) =>
                {
                    return Err(Error::invalid("destination platform is invalid"));
                }
                DestinationKind::Notify { event_types, .. } if event_types.len() > 32 => {
                    return Err(Error::invalid("too many notify event types"));
                }
                DestinationKind::Notify { event_types, .. }
                    if event_types.iter().any(|event| !valid_text(event, 64)) =>
                {
                    return Err(Error::invalid("notify event type is invalid"));
                }
                _ => {}
            }
        }
        if d.unmediated_paths
            .iter()
            .chain(d.unknown_paths.iter())
            .any(|path| !valid_text(path, 256))
        {
            return Err(Error::invalid("declaration path is invalid"));
        }
        let signature = org.map(|org| org.standing(d)).transpose()?;
        Ok(Self {
            declaration,
            sequence,
            signature,
        })
    }
    pub fn declaration(&self) -> &EgressDeclaration {
        &self.declaration.statement
    }
    /// Authenticated member statement for the plaintext inventory's public inspection surface.
    pub fn signed_declaration(&self) -> &Signed<EgressDeclaration> {
        &self.declaration
    }
    pub fn sequence(&self) -> Seq {
        self.sequence
    }
    pub fn assurance(&self) -> EgressAssurance {
        match self.signature {
            Some(OrgSignature::Counts) => EgressAssurance::LocallyEnforced,
            _ => EgressAssurance::Declared,
        }
    }
    /// What the signature of the member's organization is worth, if there is one.
    pub fn org_signature(&self) -> Option<OrgSignature> {
        self.signature
    }
    pub fn freshness(&self, generation: Generation, now: Timestamp) -> DeclarationFreshness {
        let d = self.declaration();
        if d.policy_generation == generation
            && now
                .checked_since(d.issued_at)
                .is_some_and(|age| age <= d.refresh_interval)
        {
            DeclarationFreshness::Current
        } else {
            DeclarationFreshness::Stale
        }
    }
    pub fn authorize_destination(
        &self,
        destination: DestinationId,
        generation: Generation,
        now: Timestamp,
        approved: Option<&BTreeSet<DestinationId>>,
    ) -> Result<(), Error> {
        if self.freshness(generation, now) != DeclarationFreshness::Current {
            return Err(Error::new(
                Outcome::PolicyInputStale,
                "egress declaration expired or generation changed",
            ));
        }
        if !self
            .declaration()
            .destinations
            .iter()
            .any(|d| d.id == destination)
            || approved.is_some_and(|a| !a.contains(&destination))
        {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "destination not declared or not approved",
            ));
        }
        Ok(())
    }
    pub fn check_admission(&self, approved: &BTreeSet<DestinationId>) -> Result<(), Error> {
        if self
            .declaration()
            .destinations
            .iter()
            .all(|d| approved.contains(&d.id))
        {
            Ok(())
        } else {
            Err(Error::new(Outcome::NotAdmitted, "destination-not-approved"))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpansionPolicy {
    Notify,
    Hold,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressExpansion {
    pub event: String,
    pub added: BTreeSet<DestinationId>,
    pub sends_paused: bool,
    pub outcome: Option<Outcome>,
}
pub fn expansion(
    before: &BTreeSet<DestinationId>,
    after: &BTreeSet<DestinationId>,
    policy: ExpansionPolicy,
    confirmed: bool,
) -> EgressExpansion {
    let added: BTreeSet<_> = after.difference(before).copied().collect();
    let paused = !added.is_empty() && policy == ExpansionPolicy::Hold && !confirmed;
    EgressExpansion {
        event: "egress-expansion".into(),
        added,
        sends_paused: paused,
        outcome: paused.then_some(Outcome::CeremonyRequired),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeclarationView {
    pub member: PrincipalId,
    pub device: DeviceId,
    pub freshness: DeclarationFreshness,
    pub age: Option<DurationMs>,
    pub assurance: Option<EgressAssurance>,
    /// What the signature of the member's organization is worth, if there is one.
    pub org_signature: Option<OrgSignature>,
    pub unknown_paths: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DestinationCount {
    pub stale: bool,
    pub destination: String,
    pub members: usize,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlaintextInventory {
    pub destinations: Vec<DestinationCount>,
    pub notify: Vec<DestinationCount>,
    pub members: Vec<DeclarationView>,
}
impl PlaintextInventory {
    pub fn render(&self) -> String {
        let list = self
            .destinations
            .iter()
            .filter(|d| !d.stale)
            .map(|d| format!("{} ({})", d.destination, d.members))
            .collect::<Vec<_>>()
            .join(", ");
        let mut text = format!(
            "Members declare that content in this space reaches: {}.",
            if list.is_empty() {
                "no declared destinations"
            } else {
                &list
            }
        );
        for n in self.notify.iter().filter(|n| !n.stale) {
            text.push_str(&format!(
                " Activity of this space is reported to {} for {} member{} (notify).",
                escaped_text(&n.destination),
                n.members,
                if n.members == 1 { "" } else { "s" }
            ));
        }
        for d in self.destinations.iter().filter(|d| d.stale) {
            text.push_str(&format!(
                " Last reported (stale): {} ({}).",
                d.destination, d.members
            ));
        }
        for n in self.notify.iter().filter(|n| n.stale) {
            text.push_str(&format!(
                " Last reported activity notices (stale): {} ({}).",
                escaped_text(&n.destination),
                n.members
            ));
        }
        let unknown = self
            .members
            .iter()
            .filter(|m| m.freshness == DeclarationFreshness::Missing || !m.unknown_paths.is_empty())
            .map(|m| m.member)
            .collect::<BTreeSet<_>>()
            .len();
        text.push_str(&format!(
            " Members with unknown paths or missing reports: {unknown}."
        ));
        let missing = self
            .members
            .iter()
            .filter(|m| m.freshness != DeclarationFreshness::Current)
            .map(|m| m.member)
            .collect::<BTreeSet<_>>()
            .len();
        if missing > 0 {
            text.push_str(&format!(
                " {missing} member{} ha{} no current declaration.",
                if missing == 1 { "" } else { "s" },
                if missing == 1 { "s" } else { "ve" }
            ));
        }
        for m in &self.members {
            let state = match m.freshness {
                DeclarationFreshness::Current => "current",
                DeclarationFreshness::Stale => "stale",
                DeclarationFreshness::Missing => "missing",
            };
            let age = m.age.map_or_else(|| "unknown age".into(), age_text);
            let assurance = match m.assurance {
                Some(EgressAssurance::Declared) => "declared",
                Some(EgressAssurance::LocallyEnforced) => "locally-enforced",
                None => "no assurance",
            };
            text.push_str(&format!(
                " Member {}/{}: {state} ({age}); {assurance}.",
                m.member, m.device
            ));
            if let Some(why) = m.org_signature.and_then(OrgSignature::shortfall) {
                text.push_str(&format!(
                    " Its organization's signature does not count: {why}."
                ));
            }
            if !m.unknown_paths.is_empty() {
                text.push_str(&format!(
                    " Unknown paths for {}: {}.",
                    m.member,
                    m.unknown_paths
                        .iter()
                        .map(|path| escaped_text(path))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        text.push_str(" Endpoint encryption ends at the receiving device. Hosted models process the plaintext sent to them. Declarations are statements by members, not verified facts. A malicious member can lie in its declaration; an approved provider can still receive a secret hidden inside an ordinary-looking prompt (sealed secrets exist so that real credentials never need to be in a prompt at all); the approved-destination list only works against members who declare honestly.");
        text
    }
}

fn age_text(age: DurationMs) -> String {
    let hours = age.as_millis() / DurationMs::from_hours(1).as_millis();
    if hours >= 24 {
        let days = hours / 24;
        format!("{days} day{} old", if days == 1 { "" } else { "s" })
    } else {
        format!("{hours} hour{} old", if hours == 1 { "" } else { "s" })
    }
}
/// No declaration mutates `roster`. Unknown declarations cannot inject extra members.
pub fn plaintext_inventory(
    space: SpaceId,
    roster: &[Member],
    declarations: &[SequencedDeclaration],
    generations: &BTreeMap<(PrincipalId, DeviceId), Generation>,
    now: Timestamp,
) -> PlaintextInventory {
    let mut destinations: BTreeMap<(bool, String), BTreeSet<PrincipalId>> = BTreeMap::new();
    let mut notify: BTreeMap<(bool, String), BTreeSet<PrincipalId>> = BTreeMap::new();
    let mut members = vec![];
    for (member, device) in roster
        .iter()
        .map(|m| (m.certificate.principal, m.certificate.device))
        .collect::<BTreeSet<_>>()
    {
        let current = declarations
            .iter()
            .filter(|d| {
                let declaration = d.declaration();
                declaration.space == space
                    && declaration.member == member
                    && declaration.device == device
            })
            .max_by_key(|d| d.sequence);
        let mut view = DeclarationView {
            member,
            device,
            freshness: DeclarationFreshness::Missing,
            age: None,
            assurance: None,
            org_signature: None,
            unknown_paths: vec![],
        };
        if let Some(d) = current {
            let raw = d.declaration();
            view.freshness = generations
                .get(&(member, device))
                .map_or(DeclarationFreshness::Stale, |g| d.freshness(*g, now));
            view.age = now.checked_since(raw.issued_at);
            view.assurance = Some(d.assurance());
            view.org_signature = d.org_signature();
            view.unknown_paths = raw.unknown_paths.clone();
            // Stale declarations remain visible, explicitly marked stale, never silently erase paths.
            let stale = view.freshness == DeclarationFreshness::Stale;
            for dest in &raw.destinations {
                if let DestinationKind::Notify { platform, .. } = &dest.kind {
                    notify
                        .entry((stale, platform.clone()))
                        .or_default()
                        .insert(member);
                } else {
                    destinations
                        .entry((stale, dest.display_name()))
                        .or_default()
                        .insert(member);
                }
            }
            if raw.user_backup {
                destinations
                    .entry((
                        stale,
                        if raw.backup_includes_custodian_keys {
                            "secret custody backup"
                        } else {
                            "user backup"
                        }
                        .into(),
                    ))
                    .or_default()
                    .insert(member);
            }
            if raw.persists_plaintext_to_disk {
                destinations
                    .entry((stale, "plaintext on disk".into()))
                    .or_default()
                    .insert(member);
            }
        }
        members.push(view);
    }
    let counts = |map: BTreeMap<(bool, String), BTreeSet<PrincipalId>>| {
        map.into_iter()
            .map(|((stale, destination), m)| DestinationCount {
                stale,
                destination,
                members: m.len(),
            })
            .collect()
    };
    PlaintextInventory {
        destinations: counts(destinations),
        notify: counts(notify),
        members,
    }
}
