//! Bounded file inventory records under the space fence (§§7.9, 18.4, 19).
//! Leaves use the original sorted set encoding. A branch commits to each
//! populated child by hash, so losing a page cannot look like deleting files.

use super::{Inventory, inventory_key};
use crate::error::{BrokerError, BrokerResult};
use crate::wire::{decode, encode, state_key};
use rtk_proto::DedupKey;
use rtk_store::{ApplyTxn, StateTable, StoreResult};
use std::collections::BTreeMap;

const LEAF: usize = 64;

pub(super) fn check_size(size: usize) -> BrokerResult<()> {
    crate::succession::check_capacity("file inventory entries", size, 262_144)?;
    Ok(())
}
// An empty RCE set followed by more bytes is never a valid leaf.
const BRANCH: &[u8] = &[0, 1];
type Children = BTreeMap<u8, [u8; 32]>;
type Writes = Vec<(DedupKey, Vec<u8>)>;

fn key(prefix: &[u8]) -> DedupKey {
    if prefix.is_empty() {
        inventory_key()
    } else {
        state_key("file-inventory-page", prefix)
    }
}

fn broken() -> BrokerError {
    BrokerError::Failed("incomplete attachment inventory")
}

fn children(bytes: &[u8], depth: usize) -> BrokerResult<Option<Children>> {
    let Some(body) = bytes.strip_prefix(BRANCH) else {
        return Ok(None);
    };
    let map: Children = decode(body)?;
    if depth >= 32 || map.is_empty() {
        return Err(broken());
    }
    Ok(Some(map))
}

fn page(bytes: Option<Vec<u8>>, digest: [u8; 32]) -> BrokerResult<Vec<u8>> {
    bytes
        .filter(|data| rtk_crypto::sha256(data) == digest)
        .ok_or_else(broken)
}

fn leaf(bytes: &[u8], prefix: &[u8]) -> BrokerResult<Inventory> {
    let ids: Inventory = decode(bytes)?;
    if !prefix.is_empty() && (ids.len() > LEAF || !ids.iter().all(|id| id.starts_with(prefix))) {
        return Err(broken());
    }
    Ok(ids)
}

#[derive(Default)]
pub(super) struct Index {
    pub files: Inventory,
    pub pages: Vec<DedupKey>,
}

pub(super) async fn read(
    tx: &mut impl rtk_store::SequencedTxn,
    only: Option<[u8; 32]>,
) -> BrokerResult<Index> {
    collect(tx, only, |tx, key| {
        Box::pin(tx.get(StateTable::Registers, key))
    })
    .await
}

pub(super) async fn applied(tx: &mut impl ApplyTxn, only: Option<[u8; 32]>) -> BrokerResult<Index> {
    collect(tx, only, |tx, key| {
        Box::pin(tx.get_sequenced(StateTable::Registers, key))
    })
    .await
}

type Fetch<'a> = futures::future::BoxFuture<'a, StoreResult<Option<Vec<u8>>>>;

async fn collect<T: Send>(
    tx: &mut T,
    only: Option<[u8; 32]>,
    get: fn(&mut T, DedupKey) -> Fetch<'_>,
) -> BrokerResult<Index> {
    let Some(root) = get(tx, inventory_key()).await? else {
        return Ok(Index::default());
    };
    let mut stack = vec![(Vec::new(), root)];
    let mut index = Index::default();
    while let Some((prefix, bytes)) = stack.pop() {
        let Some(map) = children(&bytes, prefix.len())? else {
            index.files.extend(leaf(&bytes, &prefix)?);
            check_size(index.files.len())?;
            continue;
        };
        for (digit, hash) in map {
            if only.is_some_and(|id| id[prefix.len()] != digit) {
                continue;
            }
            let mut child = prefix.clone();
            child.push(digit);
            let at = key(&child);
            crate::succession::check_capacity(
                "file inventory pages",
                index.pages.len() + 1,
                262_144,
            )?;
            index.pages.push(at);
            stack.push((child, page(get(tx, at).await?, hash)?));
        }
    }
    Ok(index)
}

fn branch(map: &Children) -> BrokerResult<Vec<u8>> {
    let mut bytes = BRANCH.to_vec();
    bytes.extend(encode(map)?);
    Ok(bytes)
}

// Repartition only a full leaf. The prefix grows by one byte per level.
fn split(prefix: &mut Vec<u8>, ids: Inventory, writes: &mut Writes) -> BrokerResult<Vec<u8>> {
    if ids.len() <= LEAF {
        return encode(&ids);
    }
    let mut groups = BTreeMap::<u8, Inventory>::new();
    for id in ids {
        groups
            .entry(*id.get(prefix.len()).ok_or_else(broken)?)
            .or_default()
            .insert(id);
    }
    let mut map = Children::new();
    for (digit, group) in groups {
        prefix.push(digit);
        let bytes = split(prefix, group, writes)?;
        map.insert(digit, rtk_crypto::sha256(&bytes));
        writes.push((key(prefix), bytes));
        prefix.pop();
    }
    branch(&map)
}

pub(super) fn rebuild(ids: Inventory) -> BrokerResult<Writes> {
    let mut writes = vec![];
    let root = split(&mut vec![], ids, &mut writes)?;
    writes.push((inventory_key(), root));
    Ok(writes)
}

/// Upload and retirement touch only the path for this binding. Remove
/// empty pages in the transaction that removes the parent's reference.
pub(super) async fn change(tx: &mut impl ApplyTxn, id: [u8; 32], add: bool) -> BrokerResult<bool> {
    let table = StateTable::Registers;
    let mut bytes = tx.get_sequenced(table, inventory_key()).await?;
    let mut prefix = vec![];
    let mut path = vec![];
    while let Some(ref data) = bytes {
        let Some(map) = children(data, prefix.len())? else {
            break;
        };
        let digit = id[prefix.len()];
        prefix.push(digit);
        bytes = match map.get(&digit) {
            Some(hash) => Some(page(tx.get_sequenced(table, key(&prefix)).await?, *hash)?),
            None => None,
        };
        path.push(map);
    }
    let mut ids = bytes
        .as_deref()
        .map(|b| leaf(b, &prefix))
        .transpose()?
        .unwrap_or_default();
    let changed = if add { ids.insert(id) } else { ids.remove(&id) };
    if !changed {
        return Ok(false);
    }
    let mut writes = vec![];
    let mut body = if ids.is_empty() {
        None
    } else {
        Some(split(&mut prefix, ids, &mut writes)?)
    };
    while let Some(mut parent) = path.pop() {
        let here = key(&prefix);
        let digit = prefix.pop().ok_or_else(broken)?;
        if let Some(bytes) = body {
            parent.insert(digit, rtk_crypto::sha256(&bytes));
            writes.push((here, bytes));
        } else {
            parent.remove(&digit);
            tx.delete_sequenced(table, here).await?;
        }
        body = if parent.is_empty() {
            None
        } else {
            Some(branch(&parent)?)
        };
    }
    for (key, bytes) in writes {
        tx.put_sequenced(table, key, bytes).await?;
    }
    tx.put_sequenced(
        table,
        inventory_key(),
        match body {
            Some(bytes) => bytes,
            None => encode(&Inventory::new())?,
        },
    )
    .await?;
    Ok(true)
}
