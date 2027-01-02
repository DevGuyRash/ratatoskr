//! Bodies whose signature a credential here is to judge and that no single call holds (PRD §25 C1: an
//! ingest body may be 25 MiB). They come in parts, are named by their digest, and are held for the
//! one use that asks about them.
use crate::{Custodian, Error, Result};
use rtk_types::{DurationMs, Outcome, Timestamp};
use std::{collections::BTreeMap, sync::Mutex};
use zeroize::Zeroizing;

/// The largest body a platform's signature may cover.
pub const MAX_STAGED: usize = rtk_types::defaults::INGEST_BODY_DECLARED_MAX as usize;
/// What one part may hold beside its call.
pub const STAGED_PART: usize = crate::protocol::MAX_CALL_BYTES - 64 * 1024;
/// Bodies held at once. A provider that finds no room sends its event again.
const HELD: usize = 4;
const WAIT: DurationMs = DurationMs::from_mins(1);

struct Body {
    size: usize,
    bytes: Zeroizing<Vec<u8>>,
    touched: Timestamp,
}
#[derive(Default)]
pub(crate) struct Staged(Mutex<BTreeMap<[u8; 32], Body>>);

impl Custodian {
    /// Take the next part of the body whose digest is `digest`. A first part starts it anew.
    pub(crate) fn stage(
        &self,
        digest: [u8; 32],
        size: u32,
        offset: u32,
        part: &[u8],
    ) -> Result<()> {
        let (size, offset, now) = (size as usize, offset as usize, self.now());
        if size > MAX_STAGED || part.is_empty() || part.len() > size.saturating_sub(offset) {
            return Err(Outcome::Malformed.into());
        }
        let mut held = self.staged_bodies()?;
        held.retain(|_, body| now.saturating_since(body.touched) < WAIT);
        if offset == 0 {
            if !held.contains_key(&digest) && held.len() >= HELD {
                return Err(Outcome::Overloaded.into());
            }
            let bytes = Zeroizing::new(Vec::with_capacity(size));
            let touched = now;
            held.insert(
                digest,
                Body {
                    size,
                    bytes,
                    touched,
                },
            );
        }
        let body = held.get_mut(&digest).ok_or(Outcome::NotFound)?;
        if body.size != size || body.bytes.len() != offset {
            return Err(Outcome::CasConflict.into());
        }
        body.bytes.extend_from_slice(part);
        body.touched = now;
        Ok(())
    }
    /// The whole body `digest` names, which is held no longer.
    pub(super) fn staged(&self, digest: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        let body = self
            .staged_bodies()?
            .remove(digest)
            .ok_or(Outcome::NotFound)?;
        if rtk_crypto::sha256(&body.bytes) != *digest {
            return Err(Outcome::Malformed.into());
        }
        Ok(body.bytes)
    }
    fn staged_bodies(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<[u8; 32], Body>>> {
        let held = self.inner.platform_staged.0.lock();
        held.map_err(|_| Error::failed("staged bodies"))
    }
}
