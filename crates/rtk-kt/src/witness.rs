//! Witness records, independence counting, C2SP cosignatures, and the witness endpoint core.

use crate::crypto::{TransparencyPublicKey, TransparencySigningKey};
use crate::error::KtError;
use crate::log::{CheckpointNote, LogHead, NoteSignature, verify_consistency};
use crate::storage::{StoredHead, WitnessStore};
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const COSIGNATURE_PREFIX: &str = "cosignature/v1";

/// Facts that determine independence under A2/A3. Any shared fact collapses the parties into one
/// counted component.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndependenceStatement {
    /// Affiliates under common control are represented by one value.
    pub controlling_entity: String,
    /// Administrative account or team identifiers.
    pub administrators: Vec<String>,
    /// Hosting account identifiers.
    pub hosting_account: String,
    /// State backend identifiers.
    pub state_backend: String,
    /// Infrastructure identifiers the party operates.
    pub infrastructure: Vec<String>,
}

impl IndependenceStatement {
    fn facts(&self) -> BTreeSet<String> {
        let mut facts = BTreeSet::new();
        if !self.controlling_entity.is_empty() {
            facts.insert(self.controlling_entity.clone());
        }
        if !self.hosting_account.is_empty() {
            facts.insert(self.hosting_account.clone());
        }
        if !self.state_backend.is_empty() {
            facts.insert(self.state_backend.clone());
        }
        for administrator in &self.administrators {
            if !administrator.is_empty() {
                facts.insert(administrator.clone());
            }
        }
        for infrastructure in &self.infrastructure {
            if !infrastructure.is_empty() {
                facts.insert(infrastructure.clone());
            }
        }
        facts
    }
}

/// A pinned witness key and its signed independence declaration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessRecord {
    /// Stable witness name.
    pub name: String,
    /// Pinned Ed25519 key.
    pub public_key: TransparencyPublicKey,
    /// Declared operator (also used for same-operator collapse).
    pub declared_operator: String,
    /// Declared infrastructure and endpoint.
    pub declared_infrastructure: String,
    /// Direct co-signing endpoint.
    pub cosigning_endpoint: String,
    /// A3 independence facts.
    pub independence: IndependenceStatement,
    /// UTC date on which the operator began co-signing release heads.
    pub co_signing_since: Option<Timestamp>,
    /// Whether the curation statement says durable rollback-protected state exists.
    pub durable_state: bool,
}

impl WitnessRecord {
    /// A record is eligible for the curated public pool after 30 days and all curation terms.
    pub fn eligible_for_listing(&self, now: Timestamp) -> bool {
        self.durable_state
            && self
                .co_signing_since
                .is_some_and(|since| now.saturating_since(since) >= DurationMs::from_days(30))
    }
}

/// The configured witness policy for one log or space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessPolicy {
    /// Required independent signatures.
    pub k: u8,
    /// Pinned witness records.
    pub witnesses: Vec<WitnessRecord>,
    /// Host operator is never an independent witness.
    pub host_operator: Option<String>,
    /// Identity-authority operator is never an independent witness.
    pub identity_authority_operator: Option<String>,
    /// A host-controlled release signer is never an independent witness.
    pub host_release_signer: Option<String>,
    /// Custodian operator is excluded by A3.
    pub custodian_operator: Option<String>,
}

impl WitnessPolicy {
    /// Construct a policy and enforce the security lower bound `k >= 2`.
    pub fn new(k: u8, witnesses: Vec<WitnessRecord>) -> Result<Self, KtError> {
        if k < 2 || usize::from(k) > witnesses.len() {
            return Err(KtError::Bound(rtk_types::Param::KtWitnessK));
        }
        Ok(Self {
            k,
            witnesses,
            host_operator: None,
            identity_authority_operator: None,
            host_release_signer: None,
            custodian_operator: None,
        })
    }

    /// Count actual, valid, timely cosignatures from independent witnesses. Listed witnesses
    /// with no matching signature do not count, and a malformed known signature makes only that
    /// witness fail rather than discarding valid independent signatures.
    pub fn count_independent(
        &self,
        note: &CheckpointNote,
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> usize {
        let mut counted_facts: Vec<BTreeSet<String>> = Vec::new();
        let mut counted_names = BTreeSet::new();
        for record in &self.witnesses {
            let Some(cosig) = note
                .signatures
                .iter()
                .filter(|signature| {
                    signature.name == record.name
                        && signature.key_id == record.public_key.key_id_with_type(4)
                })
                .filter_map(|signature| Cosignature::from_note_signature(signature).ok())
                .find(|cosig| {
                    cosig.verify(
                        note.head
                            .checkpoint_text()
                            .ok()
                            .as_deref()
                            .unwrap_or_default()
                            .as_bytes(),
                        &record.public_key,
                    ) && cosig.is_timely(now, max_staleness)
                })
            else {
                continue;
            };
            if cosig.witness_name != record.name || !counted_names.insert(record.name.clone()) {
                continue;
            }
            let blocked = [
                self.host_operator.as_deref(),
                self.identity_authority_operator.as_deref(),
                self.host_release_signer.as_deref(),
                self.custodian_operator.as_deref(),
            ]
            .into_iter()
            .flatten()
            .any(|operator| operator == record.declared_operator);
            if blocked {
                continue;
            }
            let mut facts = record.independence.facts();
            if !record.declared_operator.is_empty() {
                facts.insert(format!("operator:{}", record.declared_operator));
            }
            if counted_facts.iter().any(|other| !other.is_disjoint(&facts)) {
                continue;
            }
            counted_facts.push(facts);
        }
        counted_facts.len()
    }

    /// Whether a note is fresh and has the required independent signatures.
    pub fn accepts(
        &self,
        note: &CheckpointNote,
        previous: Option<&LogHead>,
        consistency_proof: &[u8],
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> Result<(), KtError> {
        validate_staleness_bound(max_staleness)?;
        if let Some(previous) = previous {
            verify_consistency(previous, &note.head, consistency_proof)?;
        }
        if self.count_independent(note, now, max_staleness) < usize::from(self.k) {
            return Err(KtError::NoQuorum);
        }
        Ok(())
    }
}

/// Validate the fixed 24-hour upper bound for `kt-max-staleness`.
pub fn validate_staleness_bound(max_staleness: DurationMs) -> Result<(), KtError> {
    if max_staleness > DurationMs::from_hours(24) {
        Err(KtError::Bound(rtk_types::Param::KtMaxStaleness))
    } else {
        Ok(())
    }
}

/// A C2SP tlog-cosignature/v1 payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cosignature {
    /// Witness key name.
    pub witness_name: String,
    /// Unix timestamp in whole seconds.
    pub timestamp: u64,
    /// Raw Ed25519 signature over the protocol prefix and checkpoint text.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl Cosignature {
    /// Sign a checkpoint body at `now`.
    pub fn sign(
        witness_name: impl Into<String>,
        signer: &TransparencySigningKey,
        checkpoint_text: &[u8],
        now: Timestamp,
    ) -> Self {
        let timestamp = now.as_millis() / 1_000;
        let message = cosignature_message(timestamp, checkpoint_text);
        Self {
            witness_name: witness_name.into(),
            timestamp,
            signature: signer.sign_message(&message).to_vec(),
        }
    }

    /// Encode as a signed-note signature line payload.
    pub fn to_note_signature(&self, key: &TransparencyPublicKey) -> NoteSignature {
        let mut payload = self.timestamp.to_be_bytes().to_vec();
        payload.extend_from_slice(&self.signature);
        NoteSignature {
            name: self.witness_name.clone(),
            key_id: key.key_id_with_type(4),
            payload,
        }
    }

    /// Parse a signed-note signature payload, enforcing the 72-byte format.
    pub fn from_note_signature(signature: &NoteSignature) -> Result<Self, KtError> {
        if signature.payload.len() != 72 {
            return Err(KtError::Malformed("cosignature length"));
        }
        let timestamp = u64::from_be_bytes(
            signature.payload[..8]
                .try_into()
                .map_err(|_| KtError::Malformed("cosignature timestamp"))?,
        );
        if timestamp > i64::MAX as u64 {
            return Err(KtError::Malformed("cosignature timestamp"));
        }
        let signature_bytes = signature.payload[8..].to_vec();
        Ok(Self {
            witness_name: signature.name.clone(),
            timestamp,
            signature: signature_bytes,
        })
    }

    /// Verify the signature against the exact checkpoint body.
    pub fn verify(&self, checkpoint_text: &[u8], key: &TransparencyPublicKey) -> bool {
        key.name() == self.witness_name
            && key.verify_note_text(
                &cosignature_message(self.timestamp, checkpoint_text),
                &self.signature,
            )
    }

    /// A timestamp is timely when it is not in the future and is within the injected bound.
    pub fn is_timely(&self, now: Timestamp, max_staleness: DurationMs) -> bool {
        let timestamp = Timestamp::from_millis(self.timestamp.saturating_mul(1_000));
        timestamp <= now && now.saturating_since(timestamp) <= max_staleness
    }
}

fn cosignature_message(timestamp: u64, checkpoint_text: &[u8]) -> Vec<u8> {
    [
        format!("{COSIGNATURE_PREFIX}\ntime {timestamp}\n").as_bytes(),
        checkpoint_text,
    ]
    .concat()
}

/// Request body for the witness `add-checkpoint` endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddCheckpointRequest {
    /// Origin whose trusted log key is configured.
    pub origin: String,
    /// Client's previous tree size.
    pub old_size: u64,
    /// RFC 6962 consistency proof from `old_size` to the note's head.
    #[serde(with = "serde_bytes")]
    pub consistency_proof: Vec<u8>,
    /// C2SP signed checkpoint note.
    #[serde(with = "serde_bytes")]
    pub checkpoint: Vec<u8>,
}

/// Wire-compatible status class for a future HTTP binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WitnessHttpStatus {
    /// Accepted and signed.
    Ok = 200,
    /// Malformed request.
    BadRequest = 400,
    /// No valid log signature.
    Forbidden = 403,
    /// Unknown origin.
    NotFound = 404,
    /// Stored head does not equal the request's old size/root.
    Conflict = 409,
    /// A proof or root is invalid.
    UnprocessableEntity = 422,
    /// Storage failed.
    ServiceUnavailable = 503,
}

/// Response from the witness endpoint core.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddCheckpointResponse {
    /// HTTP status to use when binding this value to a server.
    pub status: WitnessHttpStatus,
    /// Cosignature on success.
    pub cosignature: Option<NoteSignature>,
    /// Stored size for a 409 conflict.
    pub stored_size: Option<u64>,
}

/// A witness with durable last-head state.
pub struct Witness<S: WitnessStore> {
    record: WitnessRecord,
    signer: TransparencySigningKey,
    log_key: TransparencyPublicKey,
    origin: String,
    storage: S,
    last_head: Option<StoredHead>,
}

impl<S: WitnessStore> Witness<S> {
    /// Load a witness and its rollback-protected high-water mark.
    pub fn new(
        record: WitnessRecord,
        signer: TransparencySigningKey,
        log_key: TransparencyPublicKey,
        origin: impl Into<String>,
        storage: S,
    ) -> Result<Self, KtError> {
        let origin = origin.into();
        if signer.public_key().name() != record.name
            || signer.public_key().key_id() != record.public_key.key_id()
        {
            return Err(KtError::SignatureInvalid);
        }
        let last_head = storage.witness_head(&record.name, &origin)?;
        Ok(Self {
            record,
            signer,
            log_key,
            origin,
            storage,
            last_head,
        })
    }

    /// Witness metadata.
    pub fn record(&self) -> &WitnessRecord {
        &self.record
    }

    /// Last accepted head, if any.
    pub fn last_head(&self) -> Option<StoredHead> {
        self.last_head
    }

    /// Borrow storage for integration with a surrounding writer transaction.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Check, persist, and cosign a checkpoint. Persistence occurs before the response is built.
    pub fn add_checkpoint(
        &mut self,
        request: &AddCheckpointRequest,
        now: Timestamp,
    ) -> AddCheckpointResponse {
        let parsed = match CheckpointNote::from_note(request.checkpoint.clone()) {
            Ok(note) => note,
            Err(_) => {
                return AddCheckpointResponse {
                    status: WitnessHttpStatus::BadRequest,
                    cosignature: None,
                    stored_size: None,
                };
            }
        };
        if request.origin != self.origin || parsed.head.origin != self.origin {
            return AddCheckpointResponse {
                status: WitnessHttpStatus::NotFound,
                cosignature: None,
                stored_size: None,
            };
        }
        if parsed.verify_log_signature(&self.log_key).is_err() {
            return AddCheckpointResponse {
                status: WitnessHttpStatus::Forbidden,
                cosignature: None,
                stored_size: None,
            };
        }
        let stored = self.last_head.unwrap_or(StoredHead {
            size: 0,
            root: rtk_crypto::sha256(b""),
        });
        if request.old_size != stored.size {
            return AddCheckpointResponse {
                status: WitnessHttpStatus::Conflict,
                cosignature: None,
                stored_size: Some(stored.size),
            };
        }
        if parsed.head.size < request.old_size {
            return AddCheckpointResponse {
                status: WitnessHttpStatus::BadRequest,
                cosignature: None,
                stored_size: None,
            };
        }
        let previous = LogHead {
            origin: self.origin.clone(),
            size: stored.size,
            root: stored.root,
        };
        if parsed.head.size == stored.size && parsed.head.root != stored.root {
            return AddCheckpointResponse {
                status: WitnessHttpStatus::Conflict,
                cosignature: None,
                stored_size: Some(stored.size),
            };
        }
        if verify_consistency(&previous, &parsed.head, &request.consistency_proof).is_err() {
            return AddCheckpointResponse {
                status: WitnessHttpStatus::UnprocessableEntity,
                cosignature: None,
                stored_size: None,
            };
        }
        let new_head = StoredHead {
            size: parsed.head.size,
            root: parsed.head.root,
        };
        if self
            .storage
            .save_witness_head(&self.record.name, &self.origin, new_head)
            .is_err()
        {
            return AddCheckpointResponse {
                status: WitnessHttpStatus::ServiceUnavailable,
                cosignature: None,
                stored_size: None,
            };
        }
        self.last_head = Some(new_head);
        let cosignature = Cosignature::sign(
            self.record.name.clone(),
            &self.signer,
            parsed
                .head
                .checkpoint_text()
                .as_deref()
                .unwrap_or_default()
                .as_bytes(),
            now,
        )
        .to_note_signature(&self.signer.public_key());
        AddCheckpointResponse {
            status: WitnessHttpStatus::Ok,
            cosignature: Some(cosignature),
            stored_size: None,
        }
    }
}
