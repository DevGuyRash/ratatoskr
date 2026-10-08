//! Abstract §7.11 partitioned slices and canary checking, not a custodian or adapter implementation.
use crate::Error;
use rtk_crypto::Rng;
use rtk_proto::DedupKey;
use rtk_types::{DeviceId, Outcome, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// A high-entropy rehearsal canary, never formatted or serialized.
pub struct Canary {
    value: Zeroizing<Vec<u8>>,
}
impl Canary {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.value
    }
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut random = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(random.as_mut());
        Self {
            value: Zeroizing::new(data_encoding::HEXLOWER.encode(random.as_ref()).into_bytes()),
        }
    }
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        let value = Zeroizing::new(bytes);
        if !(16..=65_536).contains(&value.len()) {
            return Err(Error::Malformed);
        }
        Ok(Self { value })
    }
    /// Scan raw, base64, base64url, hex and percent-encoded occurrences without returning them.
    pub fn scan(&self, bytes: &[u8]) -> Result<(), Error> {
        let percent = |upper: bool| -> Zeroizing<Vec<u8>> {
            let mut out = Zeroizing::new(Vec::with_capacity(self.value.len() * 3));
            let digits = if upper {
                b"0123456789ABCDEF"
            } else {
                b"0123456789abcdef"
            };
            for b in self.value.iter() {
                out.extend_from_slice(&[
                    b'%',
                    digits[(b >> 4) as usize],
                    digits[(b & 15) as usize],
                ]);
            }
            out
        };
        let encodings = [
            Zeroizing::new(self.value.to_vec()),
            Zeroizing::new(data_encoding::BASE64.encode(&self.value).into_bytes()),
            Zeroizing::new(data_encoding::BASE64_NOPAD.encode(&self.value).into_bytes()),
            Zeroizing::new(data_encoding::BASE64URL.encode(&self.value).into_bytes()),
            Zeroizing::new(
                data_encoding::BASE64URL_NOPAD
                    .encode(&self.value)
                    .into_bytes(),
            ),
            Zeroizing::new(data_encoding::HEXLOWER.encode(&self.value).into_bytes()),
            Zeroizing::new(data_encoding::HEXUPPER.encode(&self.value).into_bytes()),
            percent(true),
            percent(false),
        ];
        if encodings
            .iter()
            .any(|v| bytes.windows(v.len()).any(|w| w == v.as_slice()))
        {
            return Err(Error::Refused(Outcome::Failed));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slice {
    pub remaining: u64,
    pub spent: u64,
    pub ordinal: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Transfer {
    from: DeviceId,
    to: DeviceId,
    uses: u64,
    delivered: bool,
}
/// Durable model accounting, kept outside broker backups. Transfer debit precedes emission;
/// lost relay acknowledgements reuse a dedup key. Snapshot recovery discards outstanding slices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PartitionedBudget {
    total: u64,
    slices: BTreeMap<DeviceId, Slice>,
    transfers: BTreeMap<DedupKey, Transfer>,
    ordinals: BTreeSet<(DeviceId, u64)>,
    discarded: u64,
}
impl PartitionedBudget {
    pub fn new(owner: DeviceId, total: u64) -> Self {
        Self {
            total,
            slices: BTreeMap::from([(
                owner,
                Slice {
                    remaining: total,
                    spent: 0,
                    ordinal: 0,
                },
            )]),
            transfers: BTreeMap::new(),
            ordinals: BTreeSet::new(),
            discarded: 0,
        }
    }
    pub fn slice(&self, holder: DeviceId) -> Option<&Slice> {
        self.slices.get(&holder)
    }
    pub fn total(&self) -> u64 {
        self.total
    }
    pub fn spent(&self) -> u64 {
        self.slices.values().map(|s| s.spent).sum()
    }
    pub fn transfer(
        &mut self,
        key: DedupKey,
        from: DeviceId,
        to: DeviceId,
        uses: u64,
    ) -> Result<(), Error> {
        if let Some(prior) = self.transfers.get(&key) {
            return if (prior.from, prior.to, prior.uses) == (from, to, uses) {
                Ok(())
            } else {
                Err(Error::Refused(Outcome::HeaderMismatch))
            };
        }
        if from == to || uses == 0 {
            return Err(Error::Malformed);
        }
        let slice = self
            .slices
            .get_mut(&from)
            .ok_or(Error::Refused(Outcome::SecretBudgetExhausted))?;
        slice.remaining = slice
            .remaining
            .checked_sub(uses)
            .ok_or(Error::Refused(Outcome::SecretBudgetExhausted))?;
        self.transfers.insert(
            key,
            Transfer {
                from,
                to,
                uses,
                delivered: false,
            },
        );
        Ok(())
    }
    pub fn deliver_transfer(&mut self, key: DedupKey) -> Result<(), Error> {
        let transfer = self.transfers.get_mut(&key).ok_or(Error::Malformed)?;
        if !transfer.delivered {
            let slice = self.slices.entry(transfer.to).or_insert(Slice {
                remaining: 0,
                spent: 0,
                ordinal: 0,
            });
            slice.remaining = slice
                .remaining
                .checked_add(transfer.uses)
                .ok_or(Error::Malformed)?;
            transfer.delivered = true;
        }
        Ok(())
    }
    /// Reserve durably before the modeled external call, including calls that later fail.
    pub fn spend(
        &mut self,
        holder: DeviceId,
        now: Timestamp,
        feed_at: Timestamp,
    ) -> Result<u64, Error> {
        if now
            .checked_since(feed_at)
            .is_none_or(|age| age > rtk_types::defaults::REVOCATION_FEED_FRESHNESS)
        {
            return Err(Error::Refused(Outcome::PolicyInputStale));
        }
        let slice = self
            .slices
            .get_mut(&holder)
            .ok_or(Error::Refused(Outcome::SecretBudgetExhausted))?;
        if slice.remaining == 0 {
            return Err(Error::Refused(Outcome::SecretBudgetExhausted));
        }
        let ordinal = slice.ordinal.checked_add(1).ok_or(Error::Malformed)?;
        if self.ordinals.contains(&(holder, ordinal)) {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        slice.remaining -= 1;
        slice.spent += 1;
        slice.ordinal = ordinal;
        self.ordinals.insert((holder, ordinal));
        Ok(ordinal)
    }
    pub fn discard_after_restore(&mut self, holder: DeviceId) {
        if let Some(slice) = self.slices.get_mut(&holder) {
            self.discarded += slice.remaining;
            slice.remaining = 0;
        }
        // In-flight old envelopes also carry the restored custodian's old key and are unusable.
        for transfer in self
            .transfers
            .values_mut()
            .filter(|t| t.to == holder && !t.delivered)
        {
            self.discarded += transfer.uses;
            transfer.delivered = true;
        }
    }
    pub fn conserves_count(&self) -> bool {
        let held: u128 = self
            .slices
            .values()
            .map(|s| s.remaining as u128 + s.spent as u128)
            .sum();
        let pending: u128 = self
            .transfers
            .values()
            .filter(|t| !t.delivered)
            .map(|t| t.uses as u128)
            .sum();
        held + pending + self.discarded as u128 == self.total as u128
    }
}
