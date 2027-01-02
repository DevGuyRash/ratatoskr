//! The journal entry envelope (§19) shared by the authority journal and the
//! execution-evidence journal.
//!
//! Each entry carries its scope, its position (`applied_through + 1`), the sequencer
//! generation, the previous entry's hash, the event's deduplication key, the event body (the RCE
//! of an [`AuthorityEvent`](crate::AuthorityEvent) or [`EvidenceEvent`](crate::EvidenceEvent)),
//! and its own hash, which covers all of those. "The journal is complete" means its hash chain is
//! unbroken and its head is at or beyond the last witnessed head; [`verify_chain`] checks the
//! first half.

use rtk_types::{Generation, OrgId, PrincipalId, SpaceId};
use serde::{Deserialize, Serialize};

use crate::ProtoError;

/// A journal scope; each has exactly one owning sequencer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// A space.
    Space(SpaceId),
    /// A principal (revocations, controller sets, consent filters).
    Principal(PrincipalId),
    /// An org (KT heads, org revocations).
    Org(OrgId),
    /// The deployment as a whole.
    Deployment,
}

impl Scope {
    /// The space it is, if it is one.
    pub fn space(self) -> Option<SpaceId> {
        match self {
            Scope::Space(space) => Some(space),
            _ => None,
        }
    }

    /// The principal it is, if it is one.
    pub fn principal(self) -> Option<PrincipalId> {
        match self {
            Scope::Principal(principal) => Some(principal),
            _ => None,
        }
    }

    /// The org it is, if it is one.
    pub fn org(self) -> Option<OrgId> {
        match self {
            Scope::Org(org) => Some(org),
            _ => None,
        }
    }
}

/// The hash of a journal entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EntryHash(pub [u8; 32]);

impl EntryHash {
    /// The previous-hash of a scope's first entry.
    pub const GENESIS: EntryHash = EntryHash([0; 32]);
}

/// An event's deduplication key: a retry with the same key is recognized when its append
/// landed, and returns the earlier result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DedupKey(pub [u8; 32]);

/// Last Remove of this device in this space, including Remove + Add on a fresh
/// leaf (§4.6). Brokers must record it even when built without enrollment links.
pub fn enrollment_departure_key(device: rtk_types::DeviceId) -> DedupKey {
    DedupKey(rtk_crypto::sha256(
        &[b"ratatoskr.link.departure/1".as_slice(), device.as_bytes()].concat(),
    ))
}

/// One journal entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawEntry")]
pub struct JournalEntry {
    scope: Scope,
    position: u64,
    generation: Generation,
    prev_hash: EntryHash,
    dedup_key: DedupKey,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
    hash: EntryHash,
}

impl JournalEntry {
    /// The entry appended at `position` (positions start at 1) under `generation` after the
    /// entry whose hash is `prev_hash`; its own hash is computed here.
    pub fn new(
        scope: Scope,
        position: u64,
        generation: Generation,
        prev_hash: EntryHash,
        dedup_key: DedupKey,
        body: Vec<u8>,
    ) -> Result<Self, ProtoError> {
        if position == 0 {
            return Err(ProtoError::Invalid("journal entry: position 0"));
        }
        let hash = entry_hash(&scope, position, generation, &prev_hash, &dedup_key, &body)?;
        Ok(JournalEntry {
            scope,
            position,
            generation,
            prev_hash,
            dedup_key,
            body,
            hash,
        })
    }

    /// The entry that follows `head` in its scope.
    pub fn after(
        head: &JournalHead,
        generation: Generation,
        dedup_key: DedupKey,
        body: Vec<u8>,
    ) -> Result<Self, ProtoError> {
        let position = head
            .position
            .checked_add(1)
            .ok_or(ProtoError::Invalid("journal entry: position overflow"))?;
        JournalEntry::new(head.scope, position, generation, head.hash, dedup_key, body)
    }

    /// The scope.
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// The position.
    pub fn position(&self) -> u64 {
        self.position
    }

    /// The sequencer generation that appended it.
    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// The previous entry's hash.
    pub fn prev_hash(&self) -> EntryHash {
        self.prev_hash
    }

    /// The deduplication key.
    pub fn dedup_key(&self) -> DedupKey {
        self.dedup_key
    }

    /// The event body.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// This entry's hash.
    pub fn hash(&self) -> EntryHash {
        self.hash
    }

    /// The head this entry makes.
    pub fn head(&self) -> JournalHead {
        JournalHead {
            scope: self.scope,
            position: self.position,
            generation: self.generation,
            hash: self.hash,
        }
    }
}

/// A scope's journal head: `{position, generation, hash}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JournalHead {
    /// The scope.
    pub scope: Scope,
    /// The last position; 0 for an empty journal.
    pub position: u64,
    /// The generation of the last entry, or the fenced generation of an empty journal.
    pub generation: Generation,
    /// The last entry's hash; [`EntryHash::GENESIS`] for an empty journal.
    pub hash: EntryHash,
}

impl JournalHead {
    /// The head of an empty journal for `scope`.
    pub fn genesis(scope: Scope) -> Self {
        JournalHead {
            scope,
            position: 0,
            generation: Generation(0),
            hash: EntryHash::GENESIS,
        }
    }
}

/// Check that `entries` continue the chain from `head` without a gap: same scope, consecutive
/// positions, each entry naming the previous hash, and a generation that never decreases. Every
/// [`JournalEntry`] already carries the hash of its own fields (it is computed on construction
/// and checked on decode). Returns the new head.
pub fn verify_chain(
    head: &JournalHead,
    entries: &[JournalEntry],
) -> Result<JournalHead, ProtoError> {
    let mut current = *head;
    for entry in entries {
        let expected_position = current.position.checked_add(1);
        let linked = entry.scope == current.scope
            && Some(entry.position) == expected_position
            && entry.prev_hash == current.hash
            && entry.generation >= current.generation;
        if !linked {
            return Err(ProtoError::ChainBroken(entry.position));
        }
        current = entry.head();
    }
    Ok(current)
}

#[derive(Serialize)]
struct HashInput<'a> {
    scope: &'a Scope,
    position: u64,
    generation: Generation,
    prev_hash: &'a EntryHash,
    dedup_key: &'a DedupKey,
    body: &'a serde_bytes::Bytes,
}

fn entry_hash(
    scope: &Scope,
    position: u64,
    generation: Generation,
    prev_hash: &EntryHash,
    dedup_key: &DedupKey,
    body: &[u8],
) -> Result<EntryHash, ProtoError> {
    let input = HashInput {
        scope,
        position,
        generation,
        prev_hash,
        dedup_key,
        body: serde_bytes::Bytes::new(body),
    };
    Ok(EntryHash(crate::sign::tagged_digest(
        "ratatoskr.journal.entry",
        &input,
    )?))
}

#[derive(Deserialize)]
struct RawEntry {
    scope: Scope,
    position: u64,
    generation: Generation,
    prev_hash: EntryHash,
    dedup_key: DedupKey,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
    hash: EntryHash,
}

impl TryFrom<RawEntry> for JournalEntry {
    type Error = ProtoError;

    /// A decoded entry must carry the hash of its own fields; a chain check needs the link to
    /// its predecessor too ([`verify_chain`]).
    fn try_from(raw: RawEntry) -> Result<Self, Self::Error> {
        let entry = JournalEntry::new(
            raw.scope,
            raw.position,
            raw.generation,
            raw.prev_hash,
            raw.dedup_key,
            raw.body,
        )?;
        if entry.hash != raw.hash {
            return Err(ProtoError::ChainBroken(raw.position));
        }
        Ok(entry)
    }
}
