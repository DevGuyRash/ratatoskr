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
    pub fn alpha(&self) -> Vec<u8> {
        match self {
            Self::Principal(id) => [&[0x01u8][..], id.as_bytes()].concat(),
            Self::Handle(handle) => [&[0x02u8][..], handle.as_bytes()].concat(),
        }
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

/// Attributes carried by a KT principal entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KtAttribute {
    /// A handle binding, live or retired.
    Handle(HandleBinding),
    /// An external key's role binding.
    ExternalKeyRole(ExternalKeyRoleBinding),
    /// A two-way identity attestation digest.
    IdentityAttestation { peer: PrincipalId, digest: [u8; 32] },
    /// An implementation-owned attribute whose bytes are already canonical and non-secret.
    Opaque { name: String, value: Vec<u8> },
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
        let size = if size_text == "0" || !size_text.starts_with('0') {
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
        validate_head(&head)?;
        Ok(head)
    }
}

fn validate_origin(origin: &str) -> Result<String, KtError> {
    if origin.is_empty()
        || origin.len() > 255
        || !origin.is_ascii()
        || origin.bytes().any(|b| b.is_ascii_whitespace() || b == b'+')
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
    fn from_signed_note(signature: &signed_note::Signature) -> Self {
        Self {
            name: signature.name().to_owned(),
            key_id: signature.id(),
            payload: signature.signature().to_vec(),
        }
    }

    fn to_signed_note(&self) -> Result<signed_note::Signature, KtError> {
        Ok(signed_note::Signature::new(
            self.name.clone(),
            self.key_id,
            self.payload.clone(),
        )?)
    }
}

/// A parsed checkpoint note, retaining unknown signatures so a witness can append without
/// destroying signatures from other roles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointNote {
    /// Unsigned checkpoint body.
    pub head: LogHead,
    /// Raw note bytes, including the signature block.
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
    /// Parsed signature lines.
    pub signatures: Vec<NoteSignature>,
}

impl CheckpointNote {
    /// Construct and sign a note with the log's Ed25519 key.
    pub fn sign(head: LogHead, signer: &TransparencySigningKey) -> Result<Self, KtError> {
        let text = head.checkpoint_text()?;
        let mut note = signed_note::Note::new(text.as_bytes(), &[])?;
        note.add_sigs(&[signer])?;
        Self::from_note(note.to_bytes())
    }

    /// Parse a C2SP note and its checkpoint text.
    pub fn from_note(bytes: Vec<u8>) -> Result<Self, KtError> {
        let note = signed_note::Note::from_bytes(&bytes)?;
        let head = LogHead::parse_checkpoint_text(note.text())?;
        let signatures = parse_note_signatures(&bytes)?;
        Ok(Self {
            head,
            bytes,
            signatures,
        })
    }

    /// Append a C2SP signature line and return a newly parsed note.
    pub fn with_signature(&self, signature: NoteSignature) -> Result<Self, KtError> {
        let mut signatures = self.signatures.clone();
        signatures.push(signature);
        let signed: Vec<signed_note::Signature> = signatures
            .iter()
            .map(NoteSignature::to_signed_note)
            .collect::<Result<_, _>>()?;
        let note = signed_note::Note::new(self.head.checkpoint_text()?.as_bytes(), &signed)?;
        Self::from_note(note.to_bytes())
    }

    /// Verify that at least one valid log signature from `key` is present.
    pub fn verify_log_signature(&self, key: &TransparencyPublicKey) -> Result<(), KtError> {
        if self.signatures.iter().any(|signature| {
            signature.name == key.name()
                && signature.key_id == key.key_id()
                && signature.payload.len() == 64
                && key.verify_note_text(
                    self.head
                        .checkpoint_text()
                        .map(|text| text.into_bytes())
                        .unwrap_or_default()
                        .as_slice(),
                    &signature.payload,
                )
        }) {
            Ok(())
        } else {
            Err(KtError::SignatureInvalid)
        }
    }
}

fn parse_note_signatures(bytes: &[u8]) -> Result<Vec<NoteSignature>, KtError> {
    let text = std::str::from_utf8(bytes).map_err(|_| KtError::Malformed("signed note UTF-8"))?;
    let (_body, sig_block) = text
        .rsplit_once("\n\n")
        .ok_or(KtError::Malformed("signed note signature block"))?;
    let sig_block = sig_block
        .strip_suffix('\n')
        .ok_or(KtError::Malformed("signed note signature block"))?;
    let mut result = Vec::new();
    for line in sig_block.split('\n') {
        let parsed = signed_note::Signature::from_bytes(line.as_bytes())?;
        result.push(NoteSignature::from_signed_note(&parsed));
    }
    if result.is_empty() {
        return Err(KtError::Malformed("signed note has no signatures"));
    }
    Ok(result)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LogLeaf {
    identifier: LookupIdentifier,
    #[serde(with = "serde_bytes")]
    vrf_output: Vec<u8>,
    entry: KtEntry,
    recorded_at: Timestamp,
}

/// The result of appending one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogAppend {
    /// New witnessed-capable head.
    pub head: LogHead,
    /// Position of the new leaf (zero-based).
    pub index: u64,
    /// Leaf bytes covered by the inclusion proof.
    pub leaf: Vec<u8>,
    /// VRF proof for the identifier.
    pub vrf_proof: VrfProof,
    /// Inclusion proof at `head`.
    pub inclusion_proof: Vec<u8>,
}

/// An exact-match lookup response. It contains no neighboring entries and cannot be used to
/// enumerate the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupResponse {
    /// Requested identifier, echoed only after the caller already named it.
    pub identifier: LookupIdentifier,
    /// Current entry for the identifier.
    pub entry: KtEntry,
    /// Zero-based leaf position.
    pub index: u64,
    /// Canonical leaf bytes.
    #[serde(with = "serde_bytes")]
    pub leaf: Vec<u8>,
    /// VRF proof binding the named identifier to the index key.
    pub vrf_proof: VrfProof,
    /// Inclusion proof at `head`.
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
    /// Head at which the proof verifies.
    pub head: LogHead,
}

/// Uniform exact-match response for an unknown, private, or invisible identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotFoundResponse {
    /// Always false; the shape is intentionally identical for every absence.
    pub found: bool,
}

/// The only lookup result variants exposed by the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LookupResult {
    /// A matching entry and its proof.
    Found(Box<LookupResponse>),
    /// Uniform absence.
    NotFound(NotFoundResponse),
}

/// A memory-backed view of a persisted append-only log.
pub struct TransparencyLog<S: LogStore> {
    origin: String,
    vrf: VrfKey,
    storage: S,
    tree: MemoryBackedTree<Sha256, Vec<u8>>,
    leaves: Vec<Vec<u8>>,
    latest: BTreeMap<Vec<u8>, u64>,
}

/// The narrow client-side KT interface used by SDK and identity callers.
pub trait KtLog {
    /// Exact-match lookup through the VRF index.
    fn lookup(&self, identifier: LookupIdentifier) -> Result<LookupResult, KtError>;
    /// Current checkpoint head.
    fn head(&self) -> LogHead;
    /// Consistency proof from a previously accepted head.
    fn consistency(&self, old: &LogHead) -> Result<Vec<u8>, KtError>;
}

impl<S: LogStore> TransparencyLog<S> {
    /// Load a log from storage and rebuild its RFC 6962 tree.
    pub fn open(origin: impl Into<String>, vrf: VrfKey, storage: S) -> Result<Self, KtError> {
        let origin = validate_origin(&origin.into())?;
        let leaves = storage.leaves(&origin)?;
        if u64::try_from(leaves.len()).map_err(|_| KtError::Storage)? > MAX_CHECKPOINT_SIZE {
            return Err(KtError::Malformed("log too large"));
        }
        let mut tree = MemoryBackedTree::new();
        let mut latest = BTreeMap::new();
        for (index, leaf) in leaves.iter().enumerate() {
            if leaf.len() > 1_048_576 {
                return Err(KtError::Malformed("log leaf too large"));
            }
            let record: LogLeaf = from_slice(leaf)?;
            tree.push(leaf.clone());
            latest.insert(
                record.vrf_output,
                u64::try_from(index).map_err(|_| KtError::Storage)?,
            );
        }
        Ok(Self {
            origin,
            vrf,
            storage,
            tree,
            leaves,
            latest,
        })
    }

    /// The configured origin.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Borrow the backing storage for integration with a deployment transaction.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Current RFC 6962 tree head.
    pub fn head(&self) -> LogHead {
        let root = self.tree.root();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(root.as_bytes());
        LogHead {
            origin: self.origin.clone(),
            size: root.num_leaves(),
            root: bytes,
        }
    }

    /// Append a principal state and return proofs for the newly committed leaf.
    pub fn append(
        &mut self,
        identifier: LookupIdentifier,
        entry: KtEntry,
        recorded_at: Timestamp,
    ) -> Result<LogAppend, KtError> {
        if entry.principal
            != match &identifier {
                LookupIdentifier::Principal(id) => *id,
                LookupIdentifier::Handle(_) => entry.principal,
            }
        {
            return Err(KtError::Malformed("identifier principal mismatch"));
        }
        let vrf_proof = self.vrf.prove(&identifier.alpha())?;
        let record = LogLeaf {
            identifier: identifier.clone(),
            vrf_output: vrf_proof.output.clone(),
            entry,
            recorded_at,
        };
        let leaf = to_vec(&record)?;
        let position = u64::try_from(self.leaves.len())
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or(KtError::Storage)?;
        if position > MAX_CHECKPOINT_SIZE {
            return Err(KtError::Malformed("log size too large"));
        }
        self.storage.append_leaf(&self.origin, position, &leaf)?;
        self.tree.push(leaf.clone());
        self.leaves.push(leaf.clone());
        let index = position - 1;
        self.latest.insert(vrf_proof.output.clone(), index);
        let inclusion_proof = self
            .tree
            .prove_inclusion(usize::try_from(index).map_err(|_| KtError::Storage)?)
            .as_bytes()
            .to_vec();
        Ok(LogAppend {
            head: self.head(),
            index,
            leaf,
            vrf_proof,
            inclusion_proof,
        })
    }

    /// Generate an RFC 6962 consistency proof from `old` to the current head.
    pub fn consistency_proof(&self, old: &LogHead) -> Result<Vec<u8>, KtError> {
        let current = self.head();
        if old.origin != current.origin || old.size > current.size {
            return Err(KtError::Contradicted);
        }
        if old.size == 0 {
            if old.root != sha256(b"") {
                return Err(KtError::Contradicted);
            }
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
        Ok(self.tree.prove_consistency(additions).as_bytes().to_vec())
    }

    /// Exact-match lookup. Absence is always a successful `NotFound` response with no reason.
    pub fn lookup(&self, identifier: LookupIdentifier) -> Result<LookupResult, KtError> {
        let proof = self.vrf.prove(&identifier.alpha())?;
        let Some(index) = self.latest.get(&proof.output).copied() else {
            return Ok(LookupResult::NotFound(NotFoundResponse { found: false }));
        };
        let leaf = self
            .leaves
            .get(usize::try_from(index).map_err(|_| KtError::Storage)?)
            .ok_or(KtError::Storage)?;
        let record: LogLeaf = from_slice(leaf)?;
        if record.identifier != identifier {
            return Ok(LookupResult::NotFound(NotFoundResponse { found: false }));
        }
        let inclusion_proof = self
            .tree
            .prove_inclusion(usize::try_from(index).map_err(|_| KtError::Storage)?)
            .as_bytes()
            .to_vec();
        Ok(LookupResult::Found(Box::new(LookupResponse {
            identifier,
            entry: record.entry,
            index,
            leaf: leaf.clone(),
            vrf_proof: proof,
            inclusion_proof,
            head: self.head(),
        })))
    }
}

impl<S: LogStore> KtLog for TransparencyLog<S> {
    fn lookup(&self, identifier: LookupIdentifier) -> Result<LookupResult, KtError> {
        Self::lookup(self, identifier)
    }

    fn head(&self) -> LogHead {
        Self::head(self)
    }

    fn consistency(&self, old: &LogHead) -> Result<Vec<u8>, KtError> {
        Self::consistency_proof(self, old)
    }
}

/// Verify a lookup response without access to the log's private VRF key.
pub fn verify_lookup(
    response: &LookupResponse,
    vrf_public: VrfPublicKey,
) -> Result<&KtEntry, KtError> {
    let output = vrf_public.verify(&response.identifier.alpha(), &response.vrf_proof)?;
    let record: LogLeaf = from_slice(&response.leaf)?;
    if record.identifier != response.identifier
        || record.vrf_output != output
        || record.entry != response.entry
    {
        return Err(KtError::SignatureInvalid);
    }
    verify_inclusion(
        &response.head,
        response.index,
        &response.leaf,
        &response.inclusion_proof,
    )?;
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
        return Err(KtError::Contradicted);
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
