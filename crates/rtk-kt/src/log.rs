//! RFC 6962/9162-style append-only log, C2SP checkpoints, and VRF exact-match indexing.

use crate::crypto::{
    TransparencyPublicKey, TransparencySigningKey, VrfKey, VrfProof, VrfPublicKey,
};
use crate::error::KtError;
use crate::handles::{ExternalKeyRoleBinding, HandleBinding};
use crate::storage::LogStore;
use ct_merkle::{ConsistencyProof, InclusionProof, RootHash, mem_backed_tree::MemoryBackedTree};
use data_encoding::BASE64;
use rtk_codec::{from_slice, to_vec};
use rtk_crypto::sha256;
use rtk_proto::{ControllerSet, CustodianKeyCertificate, DeviceCertificate, PrincipalCredential};
use rtk_types::{PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;

const MAX_CHECKPOINT_SIZE: u64 = 1 << 63;

/// The value indexed by a VRF lookup. The enum is deliberately exact-match only: there is no
/// prefix or list operation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LookupIdentifier {
    /// A principal's stable identifier.
    Principal(PrincipalId),
    /// A normalized `name@org` handle.
    Handle(String),
}

impl LookupIdentifier {
    /// Canonical bytes fed to the VRF, including a type byte to prevent cross-kind collisions.
    pub fn alpha(&self) -> Result<Vec<u8>, KtError> {
        if let Self::Handle(handle) = self
            && (handle.len() > 512
                || handle.chars().any(|c| c.is_whitespace() || c.is_control())
                || !matches!(handle.split_once('@'), Some((name, org)) if !name.is_empty() && !org.is_empty() && !org.contains('@')))
        {
            return Err(KtError::Malformed("normalized handle"));
        }
        Ok(match self {
            Self::Principal(id) => [&[0x01u8][..], id.as_bytes()].concat(),
            Self::Handle(handle) => [&[0x02u8][..], handle.as_bytes()].concat(),
        })
    }
}

/// One principal's current KT state. Updates are append-only log leaves; old states remain
/// provable through their earlier inclusion proofs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtEntry {
    /// Principal represented by this entry.
    pub principal: PrincipalId,
    /// Current authenticated device set.
    pub devices: Vec<DeviceCertificate>,
    /// Custodian keys and their classes.
    pub custodian_keys: Vec<CustodianKeyCertificate>,
    /// Principal credentials issued by the identity authority.
    pub credentials: Vec<PrincipalCredential>,
    /// Controller set, when the principal has one.
    pub controller_set: Option<ControllerSet>,
    /// Handles and external-key bindings, including retired handles.
    pub attributes: Vec<KtAttribute>,
}

impl KtAttribute {
    /// Neither authenticator credentials nor monitor URLs belong in the public attribute.
    pub fn attested_key(
        key: &rtk_proto::KeyMaterial,
        purpose: rtk_proto::BindingRole,
        monitored: bool,
    ) -> Option<Self> {
        matches!(
            key,
            rtk_proto::KeyMaterial::Ssh(_) | rtk_proto::KeyMaterial::OpenPgp { .. }
        )
        .then(|| Self::AttestedKey {
            key: key.clone(),
            purpose,
            monitored,
        })
    }
}

impl KtEntry {
    /// Check an exact, independently verified external grant against the current directory (§4.11).
    pub fn holds_role(&self, grant: &rtk_proto::CredentialRole) -> bool {
        self.attributes.iter().any(|attribute| {
            matches!(attribute, KtAttribute::ExternalKeyRole(role)
            if role.key_fingerprint == grant.key.0 && role.role == grant.role.kt_name()
            && role.valid_from == grant.valid_from && role.expires_at == Some(grant.expires)
            && role.revoked_at.is_none() && role.compromised_since.is_none())
        })
    }

    /// Publish the signed credential together with the RCE authority certificate.
    /// A contact needs no access to the principal's journal to follow a renewal (§4.1).
    pub fn credential_proof(&mut self, signature: rtk_crypto::Signature, issuer: Vec<u8>) {
        self.attributes.retain(|a| {
            !matches!(
                a,
                KtAttribute::CredentialSignature(_) | KtAttribute::CredentialIssuer(_)
            )
        });
        self.attributes
            .push(KtAttribute::CredentialSignature(signature));
        self.attributes.push(KtAttribute::CredentialIssuer(issuer));
    }

    /// Replace the §20.1 decision markers from the same journal replay as
    /// the active device list. No earlier marker survives a new publication.
    /// `touch` says where a security key's touch separates a decision.
    pub fn set_deciding_devices(
        &mut self,
        decides: impl Fn(rtk_types::DeviceId, &ControllerSet) -> bool,
        touch: impl Fn(rtk_types::DeviceId) -> bool,
    ) {
        self.attributes.retain(|a| {
            !matches!(
                a,
                KtAttribute::DecidingDevice(_) | KtAttribute::TouchDevice(_)
            )
        });
        if let Some(set) = &self.controller_set {
            for listed in &self.devices {
                if decides(listed.device, set) {
                    self.attributes
                        .push(KtAttribute::DecidingDevice(listed.device));
                }
                if touch(listed.device) {
                    self.attributes
                        .push(KtAttribute::TouchDevice(listed.device));
                }
            }
        }
    }

    /// The controller whose touch `confirmed` names, if by this entry it is one at `now` and its
    /// touch separates a decision on that device (§20.1, §25 B3). That it signed the confirmation is
    /// for the caller to check, with `rtk_identity::verify_listed_presence`.
    pub fn touch_key(
        &self,
        confirmed: &rtk_proto::CeremonyConfirmation,
        now: Timestamp,
    ) -> Option<&rtk_proto::KeyMaterial> {
        let rtk_proto::CeremonyChannel::HardwareAuthenticator(presence) = &confirmed.channel else {
            return None;
        };
        self.touch_controller(confirmed.device, presence.key, now)
    }

    /// Another key that signed a grant on the same channel needs its own live binding (§4.11).
    pub fn touch_controller(
        &self,
        device: rtk_types::DeviceId,
        id: rtk_proto::ControllerKeyId,
        now: Timestamp,
    ) -> Option<&rtk_proto::KeyMaterial> {
        let holds = |role: &ExternalKeyRoleBinding| {
            role.key_fingerprint == id.0
                && role.role == rtk_proto::BindingRole::Controller.kt_name()
                && role.revoked_at.is_none()
                && role.compromised_since.is_none()
                && role.valid_from <= now
                && role.expires_at.is_some_and(|expiry| now < expiry)
        };
        if !self.attributes.contains(&KtAttribute::TouchDevice(device))
            || !self
                .attributes
                .iter()
                .any(|a| matches!(a, KtAttribute::ExternalKeyRole(role) if holds(role)))
        {
            return None;
        }
        self.controller_set
            .as_ref()?
            .keys()
            .iter()
            .find(|key| key.id().is_ok_and(|other| other == id))
    }

    /// An ambiguous or missing enrollment confirmation cannot establish first admission.
    pub fn sponsored_admission(&self) -> Option<&rtk_proto::Signed<rtk_proto::SponsoredAdmission>> {
        let mut proofs = self
            .attributes
            .iter()
            .filter_map(|attribute| match attribute {
                KtAttribute::SponsoredAdmission(proof) => Some(proof.as_ref()),
                _ => None,
            });
        let proof = proofs.next()?;
        proofs.next().is_none().then_some(proof)
    }
}

/// Attributes carried by a KT principal entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KtAttribute {
    /// The signature on the sole listed credential. A restored authority can attest
    /// membership to peers before the member reconnects (§4.7, §19).
    CredentialSignature(rtk_crypto::Signature),
    /// Canonical IdentityAuthorityKeyCertificate for the listed credential (§4.1).
    CredentialIssuer(#[serde(with = "serde_bytes")] Vec<u8>),
    /// The authority's original admission, retained across rotations and removals
    /// so a broker can start journal replay at enrollment (§4.6).
    EnrollmentCertificate(Box<rtk_proto::Signed<DeviceCertificate>>),
    /// Still eligible to decide on this principal's journal (§20.1).
    DecidingDevice(rtk_types::DeviceId),
    /// No agent reaches the person's session on this device, by its custodian's statement in the
    /// journal, so the touch of a security key there separates a decision (§12.9 CC-2, §25 B3).
    TouchDevice(rtk_types::DeviceId),
    /// The authority authenticated the first certificate's external admitting device (§4.2).
    SponsoredAdmission(Box<rtk_proto::Signed<rtk_proto::SponsoredAdmission>>),
    /// A handle binding, live or retired.
    Handle(HandleBinding),
    /// Destination authorized for one retired name. The binding carries the deadline.
    HandleForward {
        from: String,
        principal: PrincipalId,
        org: String,
    },
    /// A rename in this principal's namespace. Its spaces are never listed here (§25 F4).
    HandleRename {
        from: String,
        to: String,
        organization_initiated: bool,
        at: Timestamp,
    },
    /// An external key's role binding.
    ExternalKeyRole(ExternalKeyRoleBinding),
    /// Public material for a verified two-way statement (§4.11). Only meaningful
    /// alongside the corresponding external binding, whose lifetime it shares.
    AttestedKey {
        key: rtk_proto::KeyMaterial,
        purpose: rtk_proto::BindingRole,
        monitored: bool,
    },
    /// A two-way identity attestation digest.
    IdentityAttestation { peer: PrincipalId, digest: [u8; 32] },
    /// The digest of the conformance statement a custodian key of this entry earns its class
    /// with (§25 F2: "its digest is bound into the custodian key's KT entry").
    CustodianConformance {
        /// The published custodian key the statement names.
        custodian_key: rtk_crypto::X25519Public,
        /// The key that custodian signs its statements with: relay transfers, spend
        /// reservations and use-ledger entries (§7.11).
        statement_key: rtk_crypto::VerifyingKey,
        /// Keys this custodian rotated away from, newest first. Policies and relay certificates
        /// may still name them; nothing is sealed to one.
        earlier: Vec<rtk_crypto::X25519Public>,
        /// The statement's digest.
        digest: [u8; 32],
    },
}

/// RFC 6962 tree head used by the log and witness APIs.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LogHead {
    /// The log origin.
    pub origin: String,
    /// Number of leaves.
    pub size: u64,
    /// RFC 6962 root hash.
    pub root: [u8; 32],
}

impl LogHead {
    /// The empty head for `origin`.
    pub fn empty(origin: impl Into<String>) -> Result<Self, KtError> {
        let origin = validate_origin(&origin.into())?;
        Ok(Self {
            origin,
            size: 0,
            root: sha256(b""),
        })
    }

    /// Render the three-line C2SP tlog-checkpoint body.
    pub fn checkpoint_text(&self) -> Result<String, KtError> {
        validate_head(self)?;
        Ok(format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            BASE64.encode(&self.root)
        ))
    }

    /// Parse a canonical tlog-checkpoint body. Extension lines are refused.
    pub fn parse_checkpoint_text(text: &[u8]) -> Result<Self, KtError> {
        if text.len() > 1_024 {
            return Err(KtError::Malformed("checkpoint too large"));
        }
        let text = std::str::from_utf8(text).map_err(|_| KtError::Malformed("checkpoint UTF-8"))?;
        let mut lines = text.split('\n');
        let origin = lines
            .next()
            .ok_or(KtError::Malformed("checkpoint origin"))?;
        let size_text = lines.next().ok_or(KtError::Malformed("checkpoint size"))?;
        let root_text = lines.next().ok_or(KtError::Malformed("checkpoint root"))?;
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(KtError::Malformed("checkpoint extension"));
        }
        let size = if !size_text.is_empty()
            && size_text.bytes().all(|byte| byte.is_ascii_digit())
            && (size_text == "0" || !size_text.starts_with('0'))
        {
            size_text
                .parse::<u64>()
                .map_err(|_| KtError::Malformed("checkpoint size"))?
        } else {
            return Err(KtError::Malformed("checkpoint leading zero"));
        };
        let root = BASE64
            .decode(root_text.as_bytes())
            .map_err(|_| KtError::Malformed("checkpoint root"))?;
        let root: [u8; 32] = root
            .try_into()
            .map_err(|_| KtError::Malformed("checkpoint root length"))?;
        if BASE64.encode(&root) != root_text {
            return Err(KtError::Malformed("checkpoint non-canonical base64"));
        }
        let head = Self {
            origin: validate_origin(origin)?,
            size,
            root,
        };
        if head.size > MAX_CHECKPOINT_SIZE {
            return Err(KtError::Malformed("checkpoint size too large"));
        }
        Ok(head)
    }
}

fn validate_origin(origin: &str) -> Result<String, KtError> {
    if origin.is_empty()
        || origin.len() > 255
        || !origin.is_ascii()
        || origin
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'+')
    {
        return Err(KtError::Malformed("checkpoint origin"));
    }
    Ok(origin.to_owned())
}

fn validate_head(head: &LogHead) -> Result<(), KtError> {
    let _ = validate_origin(&head.origin)?;
    if head.size > MAX_CHECKPOINT_SIZE {
        return Err(KtError::Malformed("checkpoint size too large"));
    }
    if head.size == 0 && head.root != sha256(b"") {
        return Err(KtError::Malformed("empty checkpoint root"));
    }
    Ok(())
}

/// A signature on the checkpoint body in the C2SP signed-note format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteSignature {
    /// Key name from the signature line.
    pub name: String,
    /// C2SP key id.
    pub key_id: u32,
    /// Signature payload (64 bytes for a log signature, 72 for a cosignature).
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

impl NoteSignature {
    pub(crate) fn line(&self) -> Result<Vec<u8>, KtError> {
        if !crate::crypto::valid_name(&self.name)
            || self.payload.is_empty()
            || self.payload.len() > 16_384
        {
            return Err(KtError::Malformed("signed note signature"));
        }
        let encoded = BASE64.encode(&[&self.key_id.to_be_bytes()[..], &self.payload].concat());
        Ok(format!("— {} {encoded}\n", self.name).into_bytes())
    }
}

/// A parsed checkpoint note, retaining unknown signatures so a witness can append without
/// destroying signatures from other roles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<u8>", into = "Vec<u8>")]
pub struct CheckpointNote {
    /// Unsigned checkpoint body.
    pub(crate) head: LogHead,
    /// Raw note bytes, including the signature block.
    #[serde(with = "serde_bytes")]
    pub(crate) bytes: Vec<u8>,
    /// Parsed signature lines.
    pub(crate) signatures: Vec<NoteSignature>,
}

impl TryFrom<Vec<u8>> for CheckpointNote {
    type Error = KtError;
    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::from_note(bytes)
    }
}
impl From<CheckpointNote> for Vec<u8> {
    fn from(note: CheckpointNote) -> Self {
        note.bytes
    }
}

impl CheckpointNote {
    pub fn head(&self) -> &LogHead {
        &self.head
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn signatures(&self) -> &[NoteSignature] {
        &self.signatures
    }
    pub fn text(&self) -> &[u8] {
        // The first blank line was validated by the signed-note parser.
        let end = self
            .bytes
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .unwrap_or(0);
        &self.bytes[..end + 1]
    }
    /// Construct and sign a note with the log's Ed25519 key.
    pub fn sign(head: LogHead, signer: &TransparencySigningKey) -> Result<Self, KtError> {
        let text = head.checkpoint_text()?;
        let signature = NoteSignature {
            name: signer.name().to_owned(),
            key_id: signer.public_key().key_id(),
            payload: signer
                .sign_c2sp(crate::crypto::NoteRole::Log, text.as_bytes())?
                .to_vec(),
        };
        Self::from_note([text.as_bytes(), b"\n", &signature.line()?].concat())
    }

    /// Parse a C2SP note and its checkpoint text.
    pub fn from_note(bytes: Vec<u8>) -> Result<Self, KtError> {
        if bytes.len() > 16_384 {
            return Err(KtError::Malformed("checkpoint note too large"));
        }
        let text =
            std::str::from_utf8(&bytes).map_err(|_| KtError::Malformed("signed note UTF-8"))?;
        let (body, block) = text
            .split_once("\n\n")
            .ok_or(KtError::Malformed("signed note signature block"))?;
        let head = LogHead::parse_checkpoint_text(&bytes[..=body.len()])?;
        let signatures = parse_note_signatures(block)?;
        Ok(Self {
            head,
            bytes,
            signatures,
        })
    }

    /// Append a C2SP signature line and return a newly parsed note.
    pub fn with_signature(&self, signature: NoteSignature) -> Result<Self, KtError> {
        let mut bytes = self.bytes.clone();
        bytes.extend(signature.line()?);
        Self::from_note(bytes)
    }

    /// Start a new witnessing round from the log's signed text alone.
    /// A previous round may already have filled the signature block.
    pub fn log_only(&self, key: &TransparencyPublicKey) -> Result<Self, KtError> {
        let line = self.log_signature(key)?.line()?;
        Self::from_note([self.text(), b"\n", &line].concat())
    }

    /// Require a signature from `key` and verify every line attributed to it.
    pub fn verify_log_signature(&self, key: &TransparencyPublicKey) -> Result<(), KtError> {
        self.log_signature(key).map(drop)
    }

    fn log_signature(&self, key: &TransparencyPublicKey) -> Result<&NoteSignature, KtError> {
        let mut first = None;
        self.verify_lines(key.name(), key.key_id(), |line| {
            first.get_or_insert(line);
            key.verify_message(self.text(), &line.payload)
        })?;
        first.ok_or(KtError::SignatureInvalid)
    }

    /// C2SP signed-note §Signature verification. Only the pair identifies a
    /// known key. A good line never excuses a bad one for that key.
    pub(crate) fn verify_lines<'a>(
        &'a self,
        name: &str,
        id: u32,
        mut verify: impl FnMut(&'a NoteSignature) -> bool,
    ) -> Result<(), KtError> {
        for line in &self.signatures {
            if line.name == name && line.key_id == id && !verify(line) {
                rtk_crypto::log::note!(
                    Refused,
                    rtk_crypto::log::Step::Proof,
                    "invalid checkpoint signature for a known key",
                    outcome = rtk_types::Outcome::SignatureInvalid
                );
                return Err(KtError::SignatureInvalid);
            }
        }
        Ok(())
    }
}

fn parse_note_signatures(block: &str) -> Result<Vec<NoteSignature>, KtError> {
    let malformed = || KtError::Malformed("signed note signature block");
    let mut result = Vec::new();
    for line in block.strip_suffix('\n').ok_or_else(malformed)?.split('\n') {
        if result.len() == 100 {
            return Err(malformed());
        }
        let (name, encoded) = line
            .strip_prefix("— ")
            .and_then(|s| s.split_once(' '))
            .ok_or_else(malformed)?;
        let bytes = BASE64.decode(encoded.as_bytes()).map_err(|_| malformed())?;
        let Some((id, payload)) = bytes.split_first_chunk::<4>() else {
            return Err(malformed());
        };
        if !crate::crypto::valid_name(name) || payload.is_empty() {
            return Err(malformed());
        }
        result.push(NoteSignature {
            name: name.to_owned(),
            key_id: u32::from_be_bytes(*id),
            payload: payload.to_vec(),
        });
    }
    Ok(result)
}

/// The public log leaf commits the current VRF-indexed state without exposing an entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MapCheckpoint {
    recorded_at: Timestamp,
    root: [u8; 32],
    /// The digest of the change that gave the log's server new keys (§7.6). The index stays as it
    /// was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_change: Option<[u8; 32]>,
}

/// Where a change of the server's keys stands in its own log. A witness signs a head without
/// saying which log key it was shown under, so only this proves that the witnesses saw the change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoggedKeyChange {
    pub index: u64,
    #[serde(with = "serde_bytes")]
    pub leaf: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub path: Vec<u8>,
}

impl LoggedKeyChange {
    /// Check that the log with `head` holds the change with the digest `change` here.
    pub fn verify(&self, head: &LogHead, change: &[u8; 32]) -> Result<(), KtError> {
        verify_inclusion(head, self.index, &self.leaf, &self.path)?;
        let leaf: MapCheckpoint = from_slice(&self.leaf)?;
        if leaf.key_change.as_ref() != Some(change) {
            return Err(KtError::SignatureInvalid);
        }
        Ok(())
    }
}

/// What the log stores for each leaf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Stored {
    Listing(Box<LogLeaf>),
    KeyChange(MapCheckpoint),
}

impl Stored {
    fn checkpoint(&self) -> &MapCheckpoint {
        match self {
            Self::Listing(record) => &record.checkpoint,
            Self::KeyChange(checkpoint) => checkpoint,
        }
    }
}

/// Private persisted update, used to rebuild and validate the committed state at startup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LogLeaf {
    identifier: LookupIdentifier,
    vrf_output: Vec<u8>,
    entry: KtEntry,
    salt: [u8; 32],
    checkpoint: MapCheckpoint,
}

/// The result of appending one state update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogAppend {
    pub head: LogHead,
    pub index: u64,
    /// Public timestamp and state-root commitment, never another principal's entry.
    pub leaf: Vec<u8>,
    pub vrf_proof: VrfProof,
    pub inclusion_proof: Vec<u8>,
}

/// Current exact-match state with its VRF, sparse-map, and final-checkpoint inclusion proofs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupResponse {
    pub identifier: LookupIdentifier,
    pub entry: KtEntry,
    pub index: u64,
    #[serde(with = "serde_bytes")]
    pub leaf: Vec<u8>,
    pub vrf_proof: VrfProof,
    pub salt: [u8; 32],
    /// Exactly 256 siblings, bottom-up, in the SHA-256-keyed sparse map.
    pub map_proof: Vec<[u8; 32]>,
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
    pub head: LogHead,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LookupResult {
    Found(Box<LookupResponse>),
    NotFound,
}

/// One update as it was made. The log is a function of its updates in order and its VRF key:
/// appending the same ones again yields the same leaves and the same heads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum LogUpdate {
    Listing {
        identifier: LookupIdentifier,
        entry: Box<KtEntry>,
        recorded_at: Timestamp,
    },
    /// The log's server replaced its keys. `change` is the digest of the signed change.
    KeyChange {
        change: [u8; 32],
        recorded_at: Timestamp,
    },
}

/// A persisted append-only log of sparse-map state roots.
pub struct TransparencyLog<S: LogStore> {
    origin: String,
    vrf: VrfKey,
    storage: S,
    tree: MemoryBackedTree<Sha256, Vec<u8>>,
    latest: BTreeMap<[u8; 32], LogLeaf>,
    devices: BTreeMap<PrincipalId, Listings>,
    map_nodes: BTreeMap<(u16, [u8; 32]), [u8; 32]>,
    empty_hashes: [[u8; 32]; 257],
    checkpoint: Option<Vec<u8>>,
    /// The index and the leaf of each change of the server's keys, by its digest.
    key_changes: BTreeMap<[u8; 32], (u64, Vec<u8>)>,
}

/// One view per device and key, in first publication order (§4.5).
#[derive(Default)]
struct Listings {
    // The key in the same publication that first listed a legacy link.
    links: BTreeMap<rtk_types::DeviceId, rtk_crypto::VerifyingKey>,
    seen: std::collections::HashSet<(rtk_types::DeviceId, rtk_crypto::VerifyingKey)>,
    devices: Vec<DeviceCertificate>,
}

fn value_hash(entry: &KtEntry, salt: &[u8; 32]) -> Result<[u8; 32], KtError> {
    Ok(sha256(&to_vec(&("ratatoskr.kt.value", entry, salt))?))
}

fn map_parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    sha256(&[&[1][..], left, right].concat())
}

fn verify_map(key: [u8; 32], value: [u8; 32], path: &[[u8; 32]]) -> Result<[u8; 32], KtError> {
    if path.len() != 256 {
        return Err(KtError::Malformed("sparse map proof length"));
    }
    let mut hash = sha256(&[&[0][..], &key, &value].concat());
    for (sibling, bit) in path.iter().zip((0..256).rev()) {
        hash = if key[bit / 8] & (1 << (7 - bit % 8)) == 0 {
            map_parent(&hash, sibling)
        } else {
            map_parent(sibling, &hash)
        };
    }
    Ok(hash)
}

fn check_identifier(identifier: &LookupIdentifier, entry: &KtEntry) -> Result<(), KtError> {
    identifier.alpha()?;
    if matches!(identifier, LookupIdentifier::Principal(id) if *id != entry.principal) {
        return Err(KtError::Malformed("identifier principal mismatch"));
    }
    Ok(())
}

impl<S: LogStore> TransparencyLog<S> {
    /// Rebuild the log, checking the VRF key and every recorded state-root commitment.
    pub fn open(origin: impl Into<String>, vrf: VrfKey, storage: S) -> Result<Self, KtError> {
        let origin = validate_origin(&origin.into())?;
        let mut empty_hashes = [[0; 32]; 257];
        empty_hashes[0] = sha256(b"ratatoskr.kt.empty");
        for height in 1..=256 {
            empty_hashes[height] = map_parent(&empty_hashes[height - 1], &empty_hashes[height - 1]);
        }
        let mut log = Self {
            origin,
            vrf,
            storage,
            tree: MemoryBackedTree::new(),
            latest: BTreeMap::new(),
            devices: BTreeMap::new(),
            map_nodes: BTreeMap::new(),
            empty_hashes,
            checkpoint: None,
            key_changes: BTreeMap::new(),
        };
        log.storage.visit_leaves(&log.origin, &mut |bytes| {
            if bytes.len() > 1_048_576 {
                return Err(KtError::Malformed("log leaf too large"));
            }
            let record = match from_slice(bytes)? {
                Stored::Listing(record) => *record,
                Stored::KeyChange(checkpoint) => {
                    let change = checkpoint
                        .key_change
                        .filter(|_| {
                            checkpoint.root == Self::map_root(&log.map_nodes, &log.empty_hashes)
                        })
                        .ok_or(KtError::SignatureInvalid)?;
                    let leaf = to_vec(&checkpoint)?;
                    log.key_changes
                        .entry(change)
                        .or_insert((log.tree.len(), leaf.clone()));
                    log.tree.push(leaf.clone());
                    log.checkpoint = Some(leaf);
                    return Ok(());
                }
            };
            check_identifier(&record.identifier, &record.entry)?;
            let output = log.vrf.prove(&record.identifier.alpha()?)?.output;
            if record.vrf_output != output {
                return Err(KtError::SignatureInvalid);
            }
            let checkpoint = record.checkpoint.clone();
            let key = sha256(&output);
            let path = Self::updated_map_path(
                key,
                value_hash(&record.entry, &record.salt)?,
                &Self::map_path(&log.map_nodes, &log.empty_hashes, key),
            );
            if path[256] != checkpoint.root || checkpoint.key_change.is_some() {
                return Err(KtError::SignatureInvalid);
            }
            Self::cache_map_path(&mut log.map_nodes, key, path);
            Self::remember(&mut log.devices, &record);
            log.latest.insert(key, record);
            let leaf = to_vec(&checkpoint)?;
            log.tree.push(leaf.clone());
            log.checkpoint = Some(leaf);
            Ok(())
        })?;
        Ok(log)
    }

    fn remember(devices: &mut BTreeMap<PrincipalId, Listings>, record: &LogLeaf) {
        if let LookupIdentifier::Principal(principal) = &record.identifier {
            let listed = devices.entry(*principal).or_default();
            let current: BTreeMap<_, _> = record
                .entry
                .devices
                .iter()
                .map(|cert| (cert.device, cert.device_key))
                .collect();
            for cert in &record.entry.devices {
                if listed.seen.insert((cert.device, cert.device_key)) {
                    if let rtk_proto::Admitter::Device(by) = cert.admitted_by
                        && by != cert.device
                        && let Some(key) = current.get(&by)
                    {
                        listed.links.entry(cert.device).or_insert(*key);
                    }
                    listed.devices.push(cert.clone());
                }
            }
        }
    }

    /// Signer at first publication of an exact linked device (§4.3), for
    /// older directories that did not record their signed enrollment chain.
    pub fn link_signer(&self, certificate: &DeviceCertificate) -> Option<rtk_crypto::VerifyingKey> {
        let listed = self.devices.get(&certificate.principal)?;
        if listed
            .devices
            .iter()
            .find(|c| c.device == certificate.device)?
            != certificate
        {
            return None;
        }
        listed.links.get(&certificate.device).copied()
    }

    /// Historical evidence for a principal, including devices and keys no longer current.
    pub fn device_history(&self, principal: PrincipalId) -> &[DeviceCertificate] {
        self.devices
            .get(&principal)
            .map_or(&[], |listed| &listed.devices)
    }

    fn map_root(nodes: &BTreeMap<(u16, [u8; 32]), [u8; 32]>, empty: &[[u8; 32]; 257]) -> [u8; 32] {
        nodes.get(&(0, [0; 32])).copied().unwrap_or(empty[256])
    }

    // Present and absent queries read the same 256 sibling positions. Only non-empty nodes
    // are cached; prefixes have all bits below their depth cleared.
    fn map_path(
        nodes: &BTreeMap<(u16, [u8; 32]), [u8; 32]>,
        empty: &[[u8; 32]; 257],
        mut key: [u8; 32],
    ) -> Vec<[u8; 32]> {
        let mut path = Vec::with_capacity(256);
        for bit in (0..256).rev() {
            let mask = 1 << (7 - bit % 8);
            let mut sibling = key;
            sibling[bit / 8] ^= mask;
            path.push(
                nodes
                    .get(&((bit + 1) as u16, sibling))
                    .copied()
                    .unwrap_or(empty[255 - bit]),
            );
            key[bit / 8] &= !mask;
        }
        path
    }

    // Prepare only the changed leaf-to-root path, without mutating state before durable commit.
    fn updated_map_path(key: [u8; 32], value: [u8; 32], siblings: &[[u8; 32]]) -> [[u8; 32]; 257] {
        let mut path = [[0; 32]; 257];
        path[0] = sha256(&[&[0][..], &key, &value].concat());
        for (height, sibling) in siblings.iter().enumerate() {
            let bit = 255 - height;
            path[height + 1] = if key[bit / 8] & (1 << (7 - bit % 8)) == 0 {
                map_parent(&path[height], sibling)
            } else {
                map_parent(sibling, &path[height])
            };
        }
        path
    }

    fn cache_map_path(
        nodes: &mut BTreeMap<(u16, [u8; 32]), [u8; 32]>,
        mut key: [u8; 32],
        path: [[u8; 32]; 257],
    ) {
        for (height, hash) in path.into_iter().enumerate() {
            nodes.insert(((256 - height) as u16, key), hash);
            if height < 256 {
                let bit = 255 - height;
                key[bit / 8] &= !(1 << (7 - bit % 8));
            }
        }
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn head(&self) -> LogHead {
        let root = self.tree.root();
        let mut bytes = [0; 32];
        bytes.copy_from_slice(root.as_bytes());
        LogHead {
            origin: self.origin.clone(),
            size: root.num_leaves(),
            root: bytes,
        }
    }

    /// Every update from position `from` (counted from 1), in order, each with the log's root
    /// before it.
    pub fn updates(&self, from: u64) -> Result<Vec<([u8; 32], LogUpdate)>, KtError> {
        let mut updates = Vec::new();
        let mut tree = MemoryBackedTree::<Sha256, Vec<u8>>::new();
        let mut position = 0u64;
        self.storage.visit_leaves(&self.origin, &mut |bytes| {
            position += 1;
            let stored: Stored = from_slice(bytes)?;
            let checkpoint = stored.checkpoint();
            let (leaf, recorded_at) = (to_vec(checkpoint)?, checkpoint.recorded_at);
            if position >= from {
                let mut root = [0; 32];
                root.copy_from_slice(tree.root().as_bytes());
                let update = match stored {
                    Stored::Listing(record) => LogUpdate::Listing {
                        identifier: record.identifier,
                        entry: Box::new(record.entry),
                        recorded_at,
                    },
                    Stored::KeyChange(checkpoint) => LogUpdate::KeyChange {
                        change: checkpoint.key_change.ok_or(KtError::SignatureInvalid)?,
                        recorded_at,
                    },
                };
                updates.push((root, update));
            }
            tree.push(leaf);
            Ok(())
        })?;
        Ok(updates)
    }

    fn next_position(&self) -> Result<u64, KtError> {
        self.tree
            .len()
            .checked_add(1)
            .filter(|p| *p <= MAX_CHECKPOINT_SIZE)
            .ok_or(KtError::Storage)
    }

    /// Commit that the log's server replaced its keys by the change with this digest (§7.6).
    pub fn append_key_change(
        &mut self,
        change: [u8; 32],
        recorded_at: Timestamp,
    ) -> Result<LogHead, KtError> {
        let position = self.next_position()?;
        let checkpoint = MapCheckpoint {
            recorded_at,
            root: Self::map_root(&self.map_nodes, &self.empty_hashes),
            key_change: Some(change),
        };
        let leaf = to_vec(&checkpoint)?;
        self.storage.append_leaf(
            &self.origin,
            position,
            &to_vec(&Stored::KeyChange(checkpoint))?,
        )?;
        self.key_changes
            .entry(change)
            .or_insert((position - 1, leaf.clone()));
        self.tree.push(leaf.clone());
        self.checkpoint = Some(leaf);
        Ok(self.head())
    }

    /// Where the change with this digest stands under [`Self::head`], if the log holds it.
    pub fn logged_key_change(&self, change: &[u8; 32]) -> Result<Option<LoggedKeyChange>, KtError> {
        let Some((index, leaf)) = self.key_changes.get(change) else {
            return Ok(None);
        };
        let at = usize::try_from(*index).map_err(|_| KtError::Storage)?;
        Ok(Some(LoggedKeyChange {
            index: *index,
            leaf: leaf.clone(),
            path: self.tree.prove_inclusion(at).as_bytes().to_vec(),
        }))
    }

    /// Commit an update durably before returning its checkpoint proof.
    pub fn append(
        &mut self,
        identifier: LookupIdentifier,
        entry: KtEntry,
        recorded_at: Timestamp,
    ) -> Result<LogAppend, KtError> {
        check_identifier(&identifier, &entry)?;
        let vrf_proof = self.vrf.prove(&identifier.alpha()?)?;
        let position = self.next_position()?;
        // Separate secret PRF input supplies a per-update hiding commitment; lookup inputs begin
        // with 0x01 or 0x02, so cannot collide with this domain.
        let salt = sha256(
            &self
                .vrf
                .prove(&to_vec(&(
                    "ratatoskr.kt.salt",
                    &identifier,
                    &entry,
                    position,
                    recorded_at,
                ))?)?
                .output,
        );
        let key = sha256(&vrf_proof.output);
        let mut record = LogLeaf {
            identifier,
            vrf_output: vrf_proof.output.clone(),
            entry,
            salt,
            checkpoint: MapCheckpoint {
                recorded_at,
                root: [0; 32],
                key_change: None,
            },
        };
        let path = Self::updated_map_path(
            key,
            value_hash(&record.entry, &record.salt)?,
            &Self::map_path(&self.map_nodes, &self.empty_hashes, key),
        );
        record.checkpoint.root = path[256];
        let leaf = to_vec(&record.checkpoint)?;
        let stored = Stored::Listing(Box::new(record));
        self.storage
            .append_leaf(&self.origin, position, &to_vec(&stored)?)?;
        let Stored::Listing(record) = stored else {
            return Err(KtError::Storage);
        };
        Self::cache_map_path(&mut self.map_nodes, key, path);
        Self::remember(&mut self.devices, &record);
        self.latest.insert(key, *record);
        self.tree.push(leaf.clone());
        self.checkpoint = Some(leaf.clone());
        let index = position - 1;
        Ok(LogAppend {
            head: self.head(),
            index,
            leaf,
            vrf_proof,
            inclusion_proof: self
                .tree
                .prove_inclusion(index as usize)
                .as_bytes()
                .to_vec(),
        })
    }

    pub fn consistency_proof(&self, old: &LogHead) -> Result<Vec<u8>, KtError> {
        let current = self.head();
        if old.origin != current.origin || old.size > current.size {
            return Err(KtError::Stale);
        }
        if old.size == 0 {
            validate_head(old)?;
            return Ok(Vec::new());
        }
        if old.size == current.size {
            return if old.root == current.root {
                Ok(Vec::new())
            } else {
                Err(KtError::Contradicted)
            };
        }
        let additions = usize::try_from(current.size - old.size).map_err(|_| KtError::Storage)?;
        let proof = self.tree.prove_consistency(additions).as_bytes().to_vec();
        verify_consistency(old, &current, &proof)?;
        Ok(proof)
    }

    pub fn lookup(&self, identifier: LookupIdentifier) -> Result<LookupResult, KtError> {
        let vrf_proof = self.vrf.prove(&identifier.alpha()?)?;
        let key = sha256(&vrf_proof.output);
        let map_proof = Self::map_path(&self.map_nodes, &self.empty_hashes, key);
        let Some(record) = self.latest.get(&key) else {
            return Ok(LookupResult::NotFound);
        };
        if record.identifier != identifier {
            return Err(KtError::SignatureInvalid);
        }
        let head = self.head();
        let index = head.size.checked_sub(1).ok_or(KtError::Storage)?;
        Ok(LookupResult::Found(Box::new(LookupResponse {
            identifier,
            entry: record.entry.clone(),
            index,
            leaf: self.checkpoint.clone().ok_or(KtError::Storage)?,
            vrf_proof,
            salt: record.salt,
            map_proof,
            inclusion_proof: self
                .tree
                .prove_inclusion(index as usize)
                .as_bytes()
                .to_vec(),
            head,
        })))
    }
}

/// Verify that the entry is current at the supplied head, not merely issued before it.
/// Handle results must name this principal in a live binding; authenticated retirement returns
/// `handle-retired`, while admission and monitoring additionally require the principal lookup.
pub fn verify_lookup(
    response: &LookupResponse,
    vrf_public: VrfPublicKey,
) -> Result<&KtEntry, KtError> {
    check_identifier(&response.identifier, &response.entry)?;
    let output = vrf_public.verify(&response.identifier.alpha()?, &response.vrf_proof)?;
    if response.head.size.checked_sub(1) != Some(response.index) {
        return Err(KtError::SignatureInvalid);
    }
    verify_inclusion(
        &response.head,
        response.index,
        &response.leaf,
        &response.inclusion_proof,
    )?;
    let checkpoint: MapCheckpoint = from_slice(&response.leaf)?;
    if verify_map(
        sha256(&output),
        value_hash(&response.entry, &response.salt)?,
        &response.map_proof,
    )? != checkpoint.root
    {
        return Err(KtError::SignatureInvalid);
    }
    if let LookupIdentifier::Handle(handle) = &response.identifier {
        let binding = response
            .entry
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                KtAttribute::Handle(binding)
                    if &binding.handle == handle
                        && binding.principal == response.entry.principal =>
                {
                    Some(binding)
                }
                _ => None,
            })
            .ok_or(KtError::SignatureInvalid)?;
        if binding.status != crate::HandleStatus::Active {
            return Err(KtError::HandleRetired);
        }
    }
    Ok(&response.entry)
}

/// Verify an RFC 6962 inclusion proof, with hostile-size guards before entering `ct-merkle`.
pub fn verify_inclusion(
    head: &LogHead,
    index: u64,
    leaf: &[u8],
    proof: &[u8],
) -> Result<(), KtError> {
    validate_head(head)?;
    if head.size > MAX_CHECKPOINT_SIZE || index >= MAX_CHECKPOINT_SIZE {
        return Err(KtError::Malformed("proof size"));
    }
    let proof = InclusionProof::<Sha256>::try_from_bytes(proof.to_vec())
        .map_err(|_| KtError::Malformed("inclusion proof"))?;
    let root_digest = sha2::digest::Output::<Sha256>::try_from(head.root.as_slice())
        .map_err(|_| KtError::Malformed("root length"))?;
    let root = RootHash::<Sha256>::new(root_digest, head.size);
    let leaf = leaf.to_vec();
    root.verify_inclusion(&leaf, index, &proof)
        .map_err(|_| KtError::SignatureInvalid)
}

/// Verify an RFC 6962 consistency proof. An empty old tree has an empty proof by C2SP rule.
pub fn verify_consistency(old: &LogHead, new: &LogHead, proof: &[u8]) -> Result<(), KtError> {
    validate_head(old)?;
    validate_head(new)?;
    if old.origin != new.origin || old.size > new.size {
        return Err(KtError::Stale);
    }
    if old.size == 0 {
        return if old.root == sha256(b"") && proof.is_empty() {
            Ok(())
        } else {
            Err(KtError::Contradicted)
        };
    }
    let proof = ConsistencyProof::<Sha256>::try_from_bytes(proof.to_vec())
        .map_err(|_| KtError::Malformed("consistency proof"))?;
    if old.size == new.size {
        return if old.root == new.root && proof.as_bytes().is_empty() {
            Ok(())
        } else {
            Err(KtError::Contradicted)
        };
    }
    let new_digest = sha2::digest::Output::<Sha256>::try_from(new.root.as_slice())
        .map_err(|_| KtError::Malformed("root length"))?;
    let old_digest = sha2::digest::Output::<Sha256>::try_from(old.root.as_slice())
        .map_err(|_| KtError::Malformed("root length"))?;
    let new_root = RootHash::<Sha256>::new(new_digest, new.size);
    let old_root = RootHash::<Sha256>::new(old_digest, old.size);
    new_root
        .verify_consistency(&old_root, &proof)
        .map_err(|_| KtError::Contradicted)
}
