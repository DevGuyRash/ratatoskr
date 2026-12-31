//! Parallel preparation of endpoint MLS application messages (§15.1, §6.4).
//! Nothing escapes the compute job except a proposed opening. Membership
//! decisions and the only durable ratchet writes stay in the receiver.

use rtk_mls::{ApplicationMessage, Group, KvError, MlsKv, Processed, Provider, Validation};
use rtk_proto::Deliver;
use rtk_types::OpClass;
#[cfg(feature = "test-support")]
use rtk_types::SpaceId;
use std::cell::RefCell;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

use crate::Result;
use crate::endpoint::{Ctx, Endpoint, Inner, shared_lock};
use crate::store::Tx;

type Rows = BTreeMap<Vec<u8>, Option<Zeroizing<Vec<u8>>>>;

// Learn the exact keys from the MLS provider. This includes negative
// lookups and local retirement state, without copying unrelated groups.
struct Capture<'a> {
    tx: &'a Tx<'a>,
    rows: RefCell<Rows>,
}

impl MlsKv for Capture<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        let value = MlsKv::get(self.tx, key)?;
        self.rows
            .borrow_mut()
            .insert(key.to_vec(), value.clone().map(Zeroizing::new));
        Ok(value)
    }

    fn put(&self, _: &[u8], _: &[u8]) -> Result<(), KvError> {
        Err(KvError::Unavailable)
    }

    fn delete(&self, _: &[u8]) -> Result<(), KvError> {
        Err(KvError::Unavailable)
    }
}

// An operation needing any extra input falls back to the ordinary
// transaction. In particular a missing key is not an absent value.
struct Snapshot {
    before: Rows,
    writes: RefCell<Rows>,
}

impl MlsKv for Snapshot {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        self.writes
            .borrow()
            .get(key)
            .or_else(|| self.before.get(key))
            .map(|value| value.as_ref().map(|bytes| bytes.to_vec()))
            .ok_or(KvError::Unavailable)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        if !self.before.contains_key(key) {
            return Err(KvError::Unavailable);
        }
        self.writes
            .borrow_mut()
            .insert(key.to_vec(), Some(Zeroizing::new(value.to_vec())));
        Ok(())
    }

    fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        if !self.before.contains_key(key) {
            return Err(KvError::Unavailable);
        }
        self.writes.borrow_mut().insert(key.to_vec(), None);
        Ok(())
    }
}

/// Only standing group credentials are read by application processing.
/// Never authorize a certificate change from a worker's snapshot.
fn validation<'a>(inner: &'a Inner, item: &Deliver) -> Validation<'a> {
    Validation {
        now: item.annotation.statement.delivered_at,
        profiles: &inner.profiles,
        supported: &inner.supported,
        verify_certificate: &|_| Err(rtk_mls::Error::Credential),
    }
}

pub(crate) struct Opening {
    item: Deliver,
    snapshot: Snapshot,
    app: Box<ApplicationMessage>,
    _group: tokio::sync::OwnedMutexGuard<()>,
}

impl Opening {
    /// Called only inside the ordinary MLS savepoint. A changed group,
    /// including a concurrent local send, requires processing from scratch.
    pub(crate) fn apply(
        self,
        tx: &Tx<'_>,
        item: &Deliver,
    ) -> Result<Option<Box<ApplicationMessage>>> {
        if &self.item != item {
            return Ok(None);
        }
        for (key, expected) in self.snapshot.before {
            let actual = MlsKv::get(tx, &key)
                .map_err(rtk_mls::Error::Storage)?
                .map(Zeroizing::new);
            if actual != expected {
                return Ok(None);
            }
        }
        for (key, value) in self.snapshot.writes.into_inner() {
            match value {
                Some(bytes) => MlsKv::put(tx, &key, &bytes),
                None => MlsKv::delete(tx, &key),
            }
            .map_err(rtk_mls::Error::Storage)?;
        }
        Ok(Some(self.app))
    }
}

fn capture(ctx: &mut Ctx<'_>, item: &Deliver) -> Result<Option<(Rows, rtk_crypto::SeededRng)>> {
    crate::recovery_evidence::require_ready(ctx)?;
    let annotation = crate::sequencer::verify_item(ctx, &item.annotation)?;
    let record = crate::space::load(ctx.tx, annotation.space)?;
    if !record.is_followed()
        || record.cursor.0.checked_add(1) != Some(annotation.seq.0)
        || annotation.space != item.header.statement.space
        || annotation.header_digest != item.header.digest()?
        || crate::transparent::travels(&record, &item.header.statement.kind)?
        || crate::contradiction::short(ctx.tx, annotation.space)?
    {
        return Ok(None);
    }
    let capture = Capture {
        tx: ctx.tx,
        rows: RefCell::default(),
    };
    let provider = Provider::new(&ctx.inner.crypto, ctx.rng, &capture);
    let group = Group::from_space(annotation.space);
    if !group.info(&provider, &validation(ctx.inner, item))?.active {
        return Ok(None);
    }
    let seed = Zeroizing::new(ctx.random::<32>());
    Ok(Some((
        capture.rows.into_inner(),
        rtk_crypto::SeededRng::from_seed(*seed),
    )))
}

impl Endpoint {
    /// The fallback does the full check in the original transaction and
    /// owns all refusals, local failures and their retry accounting.
    pub(crate) async fn prepare_opening(&self, item: &Deliver) -> Option<Opening> {
        if item.header.binds_ciphertext()
            || item.header.statement.op_class == OpClass::Membership
            || item.header.statement.sender_device == self.device()
            || item.mls.is_empty()
        {
            return None;
        }
        let space = item.annotation.statement.space;
        let guard = shared_lock(&self.inner.openings, space).lock_owned().await;
        let input = item.clone();
        let (before, mut rng) = self.inspect(move |ctx| capture(ctx, &input)).await.ok()??;
        let inner = self.inner.clone();
        let item = item.clone();
        self.pool
            .submit(move || {
                let snapshot = Snapshot {
                    before,
                    writes: RefCell::default(),
                };
                let app = {
                    let provider = Provider::new(&inner.crypto, &mut rng, &snapshot);
                    let group = Group::from_space(space);
                    let Processed::Application(app) = group
                        .process(
                            &provider,
                            &item.mls,
                            &item.header,
                            &validation(&inner, &item),
                        )
                        .ok()?
                    else {
                        return None;
                    };
                    app
                };
                #[cfg(feature = "test-support")]
                if item.header.statement.kind == rtk_types::Kind::Text
                    && let Some(observer) = inner.opened.get()
                {
                    observer(space);
                }
                Some(Opening {
                    item,
                    snapshot,
                    app,
                    _group: guard,
                })
            })
            .ok()?
            .await
            .ok()?
    }

    /// Test support: observe a text opening before it can be committed.
    #[cfg(feature = "test-support")]
    pub fn on_opening(&self, observer: impl Fn(SpaceId) + Send + Sync + 'static) {
        let _ = self.inner.opened.set(Box::new(observer));
    }
}
