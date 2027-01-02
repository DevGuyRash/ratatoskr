//! Witness records, independence counting, C2SP cosignatures, and the witness endpoint core.

use crate::crypto::{TransparencyPublicKey, TransparencySigningKey};
use crate::error::KtError;
use crate::log::{CheckpointNote, LogHead, NoteSignature, verify_consistency};
use crate::storage::{StoredHead, WitnessStore};
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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
        if self.controlling_entity.trim().is_empty()
            || self.hosting_account.trim().is_empty()
            || self.state_backend.trim().is_empty()
            || self.administrators.is_empty()
            || self.infrastructure.is_empty()
            || self
                .administrators
                .iter()
                .chain(&self.infrastructure)
                .any(|s| s.trim().is_empty())
        {
            return BTreeSet::new();
        }
        let mut facts = BTreeSet::from([
            format!("entity:{}", self.controlling_entity),
            format!("hosting:{}", self.hosting_account),
            format!("state:{}", self.state_backend),
        ]);
        facts.extend(self.administrators.iter().map(|s| format!("admin:{s}")));
        facts.extend(
            self.infrastructure
                .iter()
                .map(|s| format!("infrastructure:{s}")),
        );
        facts
    }
}

/// A3's one independence test for V and witness declarations. A component connected to any
/// excluded party contributes zero; other connected components contribute once, in any order.
pub fn count_independent(
    statements: &[IndependenceStatement],
    excluded: &[IndependenceStatement],
) -> usize {
    count_components(
        statements
            .iter()
            .map(IndependenceStatement::facts)
            .collect(),
        excluded,
    )
}

fn count_components(parties: Vec<BTreeSet<String>>, excluded: &[IndependenceStatement]) -> usize {
    if excluded
        .iter()
        .any(|statement| statement.facts().is_empty())
    {
        return 0;
    }
    let blocked: BTreeSet<String> = excluded
        .iter()
        .flat_map(IndependenceStatement::facts)
        .collect();
    let mut components = vec![(blocked, true)];
    for facts in parties.into_iter().filter(|facts| !facts.is_empty()) {
        let mut merged = (facts, false);
        let mut index = 0;
        while index < components.len() {
            if !components[index].0.is_disjoint(&merged.0) {
                let (facts, blocked) = components.swap_remove(index);
                merged.0.extend(facts);
                merged.1 |= blocked;
            } else {
                index += 1;
            }
        }
        components.push(merged);
    }
    components
        .into_iter()
        .filter(|(_, blocked)| !blocked)
        .count()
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
    /// Key that signs the operator's declaration; pinned with the witness record.
    pub declaration_key: rtk_crypto::VerifyingKey,
    pub declaration_signature: Option<rtk_crypto::Signature>,
}
impl WitnessRecord {
    /// Whether this witness co-signed both of two heads that one log cannot have: the same origin
    /// and size with different roots (§25 A2, "removal on proven equivocation").
    pub fn proves_equivocation(
        &self,
        first: &CheckpointNote,
        second: &CheckpointNote,
    ) -> Result<(), KtError> {
        let (a, b) = (first.head(), second.head());
        if a.origin != b.origin || a.size != b.size || a.root == b.root {
            return Err(KtError::PoolRegistrationDenied);
        }
        let signed = |note: &CheckpointNote| {
            note.signatures()
                .iter()
                .filter(|line| line.key_id == self.public_key.key_id_with_type(4))
                .filter_map(|line| Cosignature::from_note_signature(line).ok())
                .any(|cosignature| cosignature.verify(note.text(), &self.public_key))
        };
        if signed(first) && signed(second) {
            Ok(())
        } else {
            Err(KtError::SignatureInvalid)
        }
    }

    /// The first timely signature on this note that matches the pinned witness.
    pub fn timely_signature<'a>(
        &self,
        note: &'a CheckpointNote,
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> Option<&'a NoteSignature> {
        note.signatures().iter().find(|signature| {
            signature.name == self.name
                && signature.key_id == self.public_key.key_id_with_type(4)
                && Cosignature::from_note_signature(signature).is_ok_and(|cosig| {
                    cosig.is_timely(now, max_staleness)
                        && cosig.verify(note.text(), &self.public_key)
                })
        })
    }

    fn declaration(
        &self,
    ) -> (
        &str,
        &TransparencyPublicKey,
        &str,
        &str,
        &str,
        &IndependenceStatement,
    ) {
        (
            &self.name,
            &self.public_key,
            &self.declared_operator,
            &self.declared_infrastructure,
            &self.cosigning_endpoint,
            &self.independence,
        )
    }
    pub fn sign_declaration(mut self, key: &rtk_crypto::SigningKey) -> Result<Self, KtError> {
        self.declaration_key = key.verifying_key();
        self.declaration_signature = Some(key.sign(WITNESS_DECLARATION, &self.declaration())?);
        Ok(self)
    }
    pub fn verify_declaration(&self) -> Result<(), KtError> {
        if self.name != self.public_key.name()
            || self.independence.facts().is_empty()
            || self.declared_operator.trim().is_empty()
            || self.declared_infrastructure.trim().is_empty()
            || self.cosigning_endpoint.trim().is_empty()
        {
            return Err(KtError::SignatureInvalid);
        }
        self.declaration_key.verify(
            WITNESS_DECLARATION,
            &self.declaration(),
            self.declaration_signature
                .as_ref()
                .ok_or(KtError::SignatureInvalid)?,
        )?;
        Ok(())
    }
}
const WITNESS_DECLARATION: rtk_crypto::StatementClass = rtk_crypto::StatementClass::new(
    "ratatoskr.kt.witness-declaration",
    rtk_crypto::KeyClass::Witness,
);

/// The configured witness policy for one log or space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessPolicy {
    /// Required independent signatures; 0 only in a [`WitnessPolicy::member_operated`] one.
    pub k: u8,
    /// Pinned witness records.
    pub witnesses: Vec<WitnessRecord>,
    /// Host operator is never an independent witness.
    pub host_operator: IndependenceStatement,
    /// Identity-authority operator is never an independent witness; omit only when not applicable.
    pub identity_authority_operator: Option<IndependenceStatement>,
    /// A host-controlled release signer is never independent; omit only when not applicable.
    pub host_release_signer: Option<IndependenceStatement>,
    /// Custodian operator is excluded by A3; omit only when not applicable.
    pub custodian_operator: Option<IndependenceStatement>,
}

impl WitnessPolicy {
    /// Construct a policy with complete host facts and enforce `k >= 2`. Before use, callers
    /// must also supply the other excluded operators wherever those roles are applicable.
    pub fn new(
        k: u8,
        witnesses: Vec<WitnessRecord>,
        host_operator: IndependenceStatement,
    ) -> Result<Self, KtError> {
        let policy = Self {
            k,
            witnesses,
            host_operator,
            identity_authority_operator: None,
            host_release_signer: None,
            custodian_operator: None,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// The policy of a log its own members operate and no independent witness observes (§5.1,
    /// §7.6): an embedded broker's. `host` is that operator's own co-signer. It dates the heads,
    /// so a replayed one still goes stale, and it never counts: such a log has zero witnesses
    /// and no space on it earns `host-confidential`.
    pub fn member_operated(host: WitnessRecord) -> Result<Self, KtError> {
        let policy = Self {
            k: 0,
            host_operator: host.independence.clone(),
            witnesses: vec![host],
            identity_authority_operator: None,
            host_release_signer: None,
            custodian_operator: None,
        };
        policy.validate_log()?;
        Ok(policy)
    }

    /// Whether this is the policy of a log without independent witnesses.
    pub fn is_member_operated(&self) -> bool {
        self.k == 0
    }

    /// Whether these observations meet the policy at `now`: `k` independent timely
    /// cosignatures, or the operator's own timely one where nobody else observes the log.
    pub(crate) fn satisfied(
        &self,
        observations: &[(&CheckpointNote, Option<&str>)],
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> bool {
        if self.is_member_operated() {
            return self.witnesses.iter().any(|record| {
                record.verify_declaration().is_ok()
                    && cosigned(record, observations, now, max_staleness)
            });
        }
        self.count_observations(observations, now, max_staleness) >= usize::from(self.k)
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
        self.count_observations(&[(note, None)], now, max_staleness)
    }

    pub(crate) fn count_observations(
        &self,
        observations: &[(&CheckpointNote, Option<&str>)],
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> usize {
        self.count_matching(|record| cosigned(record, observations, now, max_staleness))
    }

    /// §7.6 installation check. A list that cannot form an independent quorum must
    /// never become a local pin. Actual checkpoints still need fresh cosignatures.
    pub fn validate_pins(&self) -> Result<(), KtError> {
        self.validate_minimum(usize::from(self.k))
    }

    /// A public genesis needs three independent operators even when two can sign a head.
    pub fn validate_genesis_pins(&self) -> Result<(), KtError> {
        self.validate_minimum(3.max(usize::from(self.k)))
    }

    fn validate_minimum(&self, minimum: usize) -> Result<(), KtError> {
        self.validate()?;
        let mut names = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for record in &self.witnesses {
            record.verify_declaration()?;
            if !names.insert(&record.name) || !keys.insert(record.public_key.to_bytes()) {
                return Err(KtError::WitnessListInvalid);
            }
        }
        if self.count_matching(|_| true) < minimum {
            return Err(KtError::WitnessListInvalid);
        }
        Ok(())
    }

    /// Apply the same independence rule to a subset of previously checked observations.
    pub fn count_observed_keys(&self, keys: &BTreeSet<[u8; 32]>) -> usize {
        self.count_matching(|record| keys.contains(&record.public_key.to_bytes()))
    }

    fn count_matching(&self, matches: impl Fn(&WitnessRecord) -> bool) -> usize {
        let mut parties = Vec::new();
        let mut counted_keys = BTreeSet::new();
        for record in &self.witnesses {
            if record.verify_declaration().is_err() {
                continue;
            }
            let mut facts = record.independence.facts();
            if facts.is_empty()
                || record.declared_operator.trim().is_empty()
                || record.declared_infrastructure.trim().is_empty()
            {
                continue;
            }
            facts.insert(format!("entity:{}", record.declared_operator));
            facts.insert(format!("infrastructure:{}", record.declared_infrastructure));
            if matches(record) && counted_keys.insert(record.public_key.to_bytes()) {
                parties.push(facts);
            }
        }
        let excluded = [
            Some(&self.host_operator),
            self.identity_authority_operator.as_ref(),
            self.host_release_signer.as_ref(),
            self.custodian_operator.as_ref(),
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect::<Vec<_>>();
        count_components(parties, &excluded)
    }

    /// Check a policy for reading key transparency, where a log may have no witnesses. Release
    /// trust, journal mirrors and relay keys always need a quorum: they use [`Self::validate`].
    pub fn validate_log(&self) -> Result<(), KtError> {
        if !self.is_member_operated() {
            return self.validate();
        }
        let [host] = self.witnesses.as_slice() else {
            return Err(KtError::Bound(rtk_types::Param::KtWitnessK));
        };
        host.verify_declaration()?;
        // A witness that could count belongs in a policy that requires a quorum.
        if self.count_matching(|_| true) != 0 {
            return Err(KtError::Bound(rtk_types::Param::KtWitnessK));
        }
        Ok(())
    }

    /// Check a policy that requires a quorum of independent witnesses.
    pub fn validate(&self) -> Result<(), KtError> {
        if self.host_operator.facts().is_empty() {
            return Err(KtError::Malformed("host independence statement"));
        }
        rtk_types::Param::KtWitnessK
            .check(rtk_types::defaults::Value::Count(u64::from(self.k)))
            .map_err(|_| KtError::Bound(rtk_types::Param::KtWitnessK))?;
        if usize::from(self.k) > self.witnesses.len() {
            return Err(KtError::Bound(rtk_types::Param::KtWitnessK));
        }
        Ok(())
    }
}

/// Whether an observation carries a valid, timely cosignature of `record`'s pinned key.
fn cosigned(
    record: &WitnessRecord,
    observations: &[(&CheckpointNote, Option<&str>)],
    now: Timestamp,
    max_staleness: DurationMs,
) -> bool {
    observations.iter().any(|(note, name)| {
        name.is_none_or(|name| name == record.name)
            && record.timely_signature(note, now, max_staleness).is_some()
    })
}

pub fn validate_staleness_bound(max_staleness: DurationMs) -> Result<(), KtError> {
    rtk_types::Param::KtMaxStaleness
        .check(rtk_types::defaults::Value::Duration(max_staleness))
        .map_err(|_| KtError::Bound(rtk_types::Param::KtMaxStaleness))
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
    /// Sign only a parsed checkpoint with a dedicated C2SP witness key.
    pub fn sign(
        signer: &TransparencySigningKey,
        checkpoint: &CheckpointNote,
        now: Timestamp,
    ) -> Result<Self, KtError> {
        let timestamp = now.as_millis() / 1000;
        Ok(Self {
            witness_name: signer.name().to_owned(),
            timestamp,
            signature: signer
                .sign_c2sp(
                    crate::crypto::NoteRole::Witness,
                    &cosignature_message(timestamp, checkpoint.text()),
                )?
                .to_vec(),
        })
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
            && key.verify_message(
                &cosignature_message(self.timestamp, checkpoint_text),
                &self.signature,
            )
    }

    /// Whether the witness signed recently enough to count at `now` ([`Timestamp::is_fresh`]).
    pub fn is_timely(&self, now: Timestamp, max_staleness: DurationMs) -> bool {
        Timestamp::from_millis(self.timestamp.saturating_mul(1_000)).is_fresh(now, max_staleness)
    }
}

fn cosignature_message(timestamp: u64, checkpoint_text: &[u8]) -> Vec<u8> {
    [
        format!("{COSIGNATURE_PREFIX}\ntime {timestamp}\n").as_bytes(),
        checkpoint_text,
    ]
    .concat()
}

/// C2SP tlog-witness v1.0.0 request, bounded before parsing or copying the note.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddCheckpointRequest {
    pub old_size: u64,
    #[serde(with = "serde_bytes")]
    pub consistency_proof: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub checkpoint: Vec<u8>,
}
impl AddCheckpointRequest {
    pub fn parse(bytes: &[u8]) -> Result<Self, KtError> {
        if bytes.len() > 16_384 + 63 * 45 + 26 {
            return Err(KtError::Malformed("checkpoint request size"));
        }
        let split = bytes
            .windows(2)
            .position(|pair| pair == b"\n\n")
            .ok_or(KtError::Malformed("checkpoint request header"))?;
        let header = std::str::from_utf8(&bytes[..split])
            .map_err(|_| KtError::Malformed("checkpoint request UTF-8"))?;
        let mut lines = header.split('\n');
        let size = lines
            .next()
            .and_then(|line| line.strip_prefix("old "))
            .ok_or(KtError::Malformed("checkpoint old size"))?;
        if size.is_empty()
            || !size.bytes().all(|byte| byte.is_ascii_digit())
            || (size.len() > 1 && size.starts_with('0'))
        {
            return Err(KtError::Malformed("checkpoint old size"));
        }
        let old_size = size
            .parse::<u64>()
            .map_err(|_| KtError::Malformed("checkpoint old size"))?;
        let mut consistency_proof = Vec::new();
        for (index, line) in lines.enumerate() {
            if index >= 63 || line.len() != 44 {
                return Err(KtError::Malformed("consistency proof size"));
            }
            let hash = data_encoding::BASE64
                .decode(line.as_bytes())
                .map_err(|_| KtError::Malformed("consistency proof"))?;
            if hash.len() != 32 || data_encoding::BASE64.encode(&hash) != line {
                return Err(KtError::Malformed("consistency proof"));
            }
            consistency_proof.extend(hash);
        }
        let checkpoint = &bytes[split + 2..];
        if checkpoint.len() > 16_384 {
            return Err(KtError::Malformed("checkpoint note size"));
        }
        CheckpointNote::from_note(checkpoint.to_vec())?;
        Ok(Self {
            old_size,
            consistency_proof,
            checkpoint: checkpoint.to_vec(),
        })
    }
    pub fn to_bytes(&self) -> Result<Vec<u8>, KtError> {
        self.check_size()?;
        CheckpointNote::from_note(self.checkpoint.clone())?;
        let mut bytes = format!("old {}\n", self.old_size).into_bytes();
        for hash in self.consistency_proof.as_chunks::<32>().0 {
            bytes.extend(data_encoding::BASE64.encode(hash).as_bytes());
            bytes.push(b'\n');
        }
        bytes.push(b'\n');
        bytes.extend(&self.checkpoint);
        Ok(bytes)
    }
    fn check_size(&self) -> Result<(), KtError> {
        if self.checkpoint.len() > 16_384
            || self.consistency_proof.len() > 63 * 32
            || !self.consistency_proof.len().is_multiple_of(32)
        {
            return Err(KtError::Malformed("checkpoint request size"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WitnessHttpStatus {
    Ok = 200,
    BadRequest = 400,
    Forbidden = 403,
    NotFound = 404,
    Conflict = 409,
    UnprocessableEntity = 422,
    ServiceUnavailable = 503,
    TooManyRequests = 429,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddCheckpointResponse {
    pub status: WitnessHttpStatus,
    pub cosignature: Option<NoteSignature>,
    pub stored_size: Option<u64>,
    pub refusal_clause: Option<crate::WitnessRefusalClause>,
}
impl AddCheckpointResponse {
    fn refusal(status: WitnessHttpStatus) -> Self {
        Self {
            status,
            cosignature: None,
            stored_size: None,
            refusal_clause: None,
        }
    }
    fn conflict(size: u64) -> Self {
        Self {
            status: WitnessHttpStatus::Conflict,
            cosignature: None,
            stored_size: Some(size),
            refusal_clause: None,
        }
    }
    /// Content type and body for the C2SP HTTP binding owned by rtkd-core.
    pub fn wire_body(&self) -> Result<(&'static str, Vec<u8>), KtError> {
        match self.status {
            WitnessHttpStatus::Conflict => Ok((
                "text/x.tlog.size",
                format!("{}\n", self.stored_size.ok_or(KtError::Storage)?).into_bytes(),
            )),
            WitnessHttpStatus::Ok => {
                let signature = self.cosignature.as_ref().ok_or(KtError::Storage)?;
                let mut payload = signature.key_id.to_be_bytes().to_vec();
                payload.extend(&signature.payload);
                Ok((
                    "text/plain; charset=utf-8",
                    format!(
                        "— {} {}\n",
                        signature.name,
                        data_encoding::BASE64.encode(&payload)
                    )
                    .into_bytes(),
                ))
            }
            WitnessHttpStatus::TooManyRequests if self.refusal_clause.is_none() => {
                Err(KtError::Storage)
            }
            _ => Ok((
                "text/plain; charset=utf-8",
                self.refusal_clause
                    .map(|clause| format!("witness-refused:{clause}\n").into_bytes())
                    .unwrap_or_default(),
            )),
        }
    }
}

/// The published limits apply identically to every registered origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniformWitnessPolicy {
    pub registrations_per_day: u32,
    pub checkpoints_per_log_per_minute: u32,
}
impl Default for UniformWitnessPolicy {
    fn default() -> Self {
        Self {
            registrations_per_day: 1000,
            checkpoints_per_log_per_minute: 1000,
        }
    }
}

/// Witness decisions always read durable state; handles do not cache the high-water mark.
pub struct Witness<S: WitnessStore> {
    record: WitnessRecord,
    signer: TransparencySigningKey,
    log_keys: BTreeMap<String, TransparencyPublicKey>,
    storage: S,
    policy: UniformWitnessPolicy,
    registrations: (u64, u32),
    requests: BTreeMap<String, (u64, u32)>,
    stopped: BTreeSet<String>,
}
impl<S: WitnessStore> Witness<S> {
    pub fn new(
        record: WitnessRecord,
        signer: TransparencySigningKey,
        log_key: TransparencyPublicKey,
        origin: impl Into<String>,
        storage: S,
        policy: UniformWitnessPolicy,
    ) -> Result<Self, KtError> {
        record.verify_declaration()?;
        if signer.public_key() != record.public_key || signer.name() != record.name {
            return Err(KtError::SignatureInvalid);
        }
        let origin = origin.into();
        LogHead::empty(&origin)?;
        Ok(Self {
            record,
            signer,
            log_keys: BTreeMap::from([(origin, log_key)]),
            storage,
            policy,
            registrations: (0, 0),
            requests: BTreeMap::new(),
            stopped: BTreeSet::new(),
        })
    }
    /// The logs this witness signs nothing for any more. The driver stores and publishes them. The
    /// last head of each stays, so that nothing older is signed if the operator resumes.
    pub fn set_stopped(&mut self, origins: BTreeSet<String>) {
        self.stopped = origins;
    }
    pub fn published_policy(&self) -> UniformWitnessPolicy {
        self.policy
    }
    /// Restore durable deployment pins at startup, refusing conflicts with existing pins.
    pub fn restore_deployments(
        &mut self,
        registrations: impl IntoIterator<Item = (String, TransparencyPublicKey)>,
    ) -> Result<(), KtError> {
        let mut restored = BTreeMap::new();
        for (origin, key) in registrations {
            LogHead::empty(&origin)?;
            if let Some(existing) = self.log_keys.get(&origin)
                && existing != &key
            {
                return Err(KtError::WitnessRefused(
                    crate::WitnessRefusalClause::LogKeyChange,
                ));
            }
            if restored
                .get(&origin)
                .is_some_and(|existing| existing != &key)
            {
                return Err(KtError::WitnessRefused(
                    crate::WitnessRefusalClause::LogKeyChange,
                ));
            }
            restored.insert(origin, key);
        }
        self.log_keys.extend(restored);
        Ok(())
    }
    /// Accepted keys immediately drive add-checkpoint verification for that origin. The service
    /// driver persists its registration configuration and republishes this uniform policy.
    pub fn register_deployment(
        &mut self,
        origin: &str,
        log_key: TransparencyPublicKey,
        now: Timestamp,
    ) -> Result<(), KtError> {
        LogHead::empty(origin)?;
        if self.stopped.contains(origin) {
            return Err(KtError::WitnessRefused(
                crate::WitnessRefusalClause::StoppedByOperator,
            ));
        }
        if let Some(existing) = self.log_keys.get(origin) {
            return if existing == &log_key {
                Ok(())
            } else {
                Err(KtError::WitnessRefused(
                    crate::WitnessRefusalClause::LogKeyChange,
                ))
            };
        }
        let day = now.as_millis() / 86_400_000;
        if self.registrations.0 != day {
            self.registrations = (day, 0);
        }
        if self.registrations.1 >= self.policy.registrations_per_day {
            return Err(KtError::WitnessRefused(
                crate::WitnessRefusalClause::RegistrationRateLimit,
            ));
        }
        self.registrations.1 += 1;
        self.log_keys.insert(origin.into(), log_key);
        Ok(())
    }
    pub fn record(&self) -> &WitnessRecord {
        &self.record
    }
    pub fn last_head(&self, origin: &str) -> Result<Option<StoredHead>, KtError> {
        self.storage.witness_head(&self.record.name, origin)
    }
    /// The persisted note includes this witness's actual cosignature, including after restart.
    pub fn latest_cosigned(&self, origin: &str) -> Result<Option<CheckpointNote>, KtError> {
        self.storage
            .witness_checkpoint(&self.record.name, origin)?
            .map(CheckpointNote::from_note)
            .transpose()
    }
    pub fn add_checkpoint(
        &mut self,
        request: &AddCheckpointRequest,
        now: Timestamp,
    ) -> AddCheckpointResponse {
        match self.check_and_store(request, now) {
            Ok(response) => response,
            Err(_) => AddCheckpointResponse::refusal(WitnessHttpStatus::ServiceUnavailable),
        }
    }
    fn check_and_store(
        &mut self,
        request: &AddCheckpointRequest,
        now: Timestamp,
    ) -> Result<AddCheckpointResponse, KtError> {
        if request.check_size().is_err() {
            return Ok(AddCheckpointResponse::refusal(
                WitnessHttpStatus::BadRequest,
            ));
        }
        let note = match CheckpointNote::from_note(request.checkpoint.clone()) {
            Ok(note) => note,
            Err(_) => {
                return Ok(AddCheckpointResponse::refusal(
                    WitnessHttpStatus::BadRequest,
                ));
            }
        };
        let origin = note.head.origin.as_str();
        let Some(log_key) = self.log_keys.get(origin) else {
            return Ok(AddCheckpointResponse::refusal(WitnessHttpStatus::NotFound));
        };
        if note.verify_log_signature(log_key).is_err() {
            return Ok(AddCheckpointResponse::refusal(WitnessHttpStatus::Forbidden));
        }
        if self.stopped.contains(origin) {
            return Ok(AddCheckpointResponse {
                refusal_clause: Some(crate::WitnessRefusalClause::StoppedByOperator),
                ..AddCheckpointResponse::refusal(WitnessHttpStatus::Forbidden)
            });
        }
        let window = now.as_millis() / 60_000;
        let request_count = self.requests.entry(origin.into()).or_insert((window, 0));
        if request_count.0 != window {
            *request_count = (window, 0);
        }
        if request_count.1 >= self.policy.checkpoints_per_log_per_minute {
            return Ok(AddCheckpointResponse {
                status: WitnessHttpStatus::TooManyRequests,
                cosignature: None,
                stored_size: None,
                refusal_clause: Some(crate::WitnessRefusalClause::CheckpointRateLimit),
            });
        }
        request_count.1 += 1;
        if request.old_size > note.head.size {
            return Ok(AddCheckpointResponse::refusal(
                WitnessHttpStatus::BadRequest,
            ));
        }
        let expected = self.last_head(origin)?;
        let stored = expected.unwrap_or(StoredHead {
            size: 0,
            root: rtk_crypto::sha256(b""),
        });
        if request.old_size != stored.size {
            return Ok(AddCheckpointResponse::conflict(stored.size));
        }
        if note.head.size == 0 && note.head.root != rtk_crypto::sha256(b"") {
            return Ok(AddCheckpointResponse::refusal(
                WitnessHttpStatus::UnprocessableEntity,
            ));
        }
        if note.head.size == stored.size && note.head.root != stored.root {
            return Ok(AddCheckpointResponse::conflict(stored.size));
        }
        let previous = LogHead {
            origin: origin.to_owned(),
            size: stored.size,
            root: stored.root,
        };
        if verify_consistency(&previous, &note.head, &request.consistency_proof).is_err() {
            return Ok(AddCheckpointResponse::refusal(
                WitnessHttpStatus::UnprocessableEntity,
            ));
        }
        let signature = Cosignature::sign(&self.signer, &note, now)?
            .to_note_signature(&self.signer.public_key());
        let cosigned = note.with_signature(signature.clone())?;
        let new = StoredHead {
            size: note.head.size,
            root: note.head.root,
        };
        match self.storage.save_witness_head(
            &self.record.name,
            origin,
            expected,
            new,
            cosigned.as_bytes(),
        ) {
            Ok(()) => Ok(AddCheckpointResponse {
                status: WitnessHttpStatus::Ok,
                cosignature: Some(signature),
                stored_size: None,
                refusal_clause: None,
            }),
            Err(KtError::StorageConflict) => Ok(AddCheckpointResponse::conflict(
                self.last_head(origin)?.map_or(0, |head| head.size),
            )),
            Err(error) => Err(error),
        }
    }
}
