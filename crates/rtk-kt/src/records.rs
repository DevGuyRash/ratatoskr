//! Durable publication of release and journal records (PRD §7.8, §9.3, §19).
//! Uses the adopted RFC 6962 tree and the same C2SP checkpoint/proof verifiers as KT.
use crate::{CheckpointNote, KtError, LogHead, LogStore, TransparencySigningKey};
use ct_merkle::mem_backed_tree::MemoryBackedTree;
use sha2::Sha256;

pub struct RecordLog<S> {
    origin: String,
    storage: S,
    tree: MemoryBackedTree<Sha256, Vec<u8>>,
}

impl<S: LogStore> RecordLog<S> {
    pub fn open(origin: String, storage: S) -> Result<Self, KtError> {
        LogHead::empty(&origin)?;
        let mut tree = MemoryBackedTree::new();
        storage.visit_leaves(&origin, &mut |leaf| {
            tree.push(leaf.to_vec());
            Ok(())
        })?;
        Ok(Self {
            origin,
            storage,
            tree,
        })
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

    /// A failed durable append leaves the in-memory tree unchanged. A second writer's CAS
    /// failure requires reopening, rather than inventing a position or overwriting a leaf.
    pub fn append(&mut self, leaf: Vec<u8>) -> Result<u64, KtError> {
        if leaf.len() > 1_048_576 {
            return Err(KtError::Malformed("record size"));
        }
        let index = self.head().size;
        let position = index
            .checked_add(1)
            .filter(|n| *n < (1 << 63))
            .ok_or(KtError::Storage)?;
        self.storage.append_leaf(&self.origin, position, &leaf)?;
        self.tree.push(leaf);
        Ok(index)
    }

    pub fn checkpoint(&self, signer: &TransparencySigningKey) -> Result<CheckpointNote, KtError> {
        CheckpointNote::sign(self.head(), signer)
    }

    pub fn inclusion(&self, index: u64) -> Result<Vec<u8>, KtError> {
        if index >= self.head().size {
            return Err(KtError::Malformed("record index"));
        }
        let index = usize::try_from(index).map_err(|_| KtError::Malformed("record index"))?;
        Ok(self.tree.prove_inclusion(index).as_bytes().to_vec())
    }

    pub fn consistency(&self, old: &LogHead) -> Result<Vec<u8>, KtError> {
        let head = self.head();
        if old.origin != head.origin || old.size > head.size {
            return Err(KtError::Stale);
        }
        let proof = if old.size == 0 || old.size == head.size {
            Vec::new()
        } else {
            let additions = usize::try_from(head.size - old.size).map_err(|_| KtError::Storage)?;
            self.tree.prove_consistency(additions).as_bytes().to_vec()
        };
        crate::verify_consistency(old, &head, &proof)?;
        Ok(proof)
    }
}

impl RecordLog<crate::SqliteStore> {
    /// Reuse an existing publication of unchanged journal metadata (PRD §19), including
    /// after a failed cosignature cycle or restart. The store indexes exact leaf bytes.
    pub fn append_once(&mut self, leaf: Vec<u8>) -> Result<u64, KtError> {
        if let Some(index) = self.storage.find_leaf(&self.origin, &leaf)? {
            return Ok(index);
        }
        self.append(leaf)
    }
}
