//! MLS exporter handoff and RFC 9605 encryption. No media key implements Debug,
//! Display or Serialize. All handoff and decryption buffers erase on drop.
use crate::{
    Error,
    machine::{Call, CallId, StreamInstance},
};
use rtk_mls::{ExporterPurpose, Group, MlsKv, Provider, Validation};
use rtk_types::{DeviceId, SpaceId};
use serde::{Deserialize, Serialize};
use sframe::{
    CipherSuite,
    frame::{
        EncryptedFrameView, MediaFrameView, MonotonicCounter,
        validation::{ReplayAttackProtectionStore, Tolerance},
    },
    key::{DecryptionKey, EncryptionKey},
};
use zeroize::Zeroizing;

pub const FRAME_BYTES: usize = 80;
pub const FRAME_MILLIS: u64 = 20;
/// Eight-byte KID, eight-byte counter, one-byte header and a 16-byte GCM tag.
pub const ENCRYPTED_FRAME_BYTES: usize = FRAME_BYTES + 17 + 16;
const SUITE: CipherSuite = CipherSuite::AesGcm128Sha256;
const MAX_HANDOFF: usize = 1024 * 1024;

/// Public metadata, authenticated by the local IPC channel. Indices are the sorted
/// device roster's ordinals for this epoch, not unexposed OpenMLS leaf indices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyContext {
    pub call: CallId,
    pub space: SpaceId,
    pub epoch: u64,
    pub own_device: DeviceId,
    pub members: Vec<DeviceId>,
    pub stream: StreamInstance,
}
impl KeyContext {
    fn validate(&self) -> Result<(), Error> {
        if self.epoch >= (1u64 << 40)
            || self.members.is_empty()
            || self.members.len() > u16::MAX as usize
            || self.members.windows(2).any(|w| w[0] >= w[1])
            || self.members.binary_search(&self.own_device).is_err()
            || self.stream.0 == 0
            || self.stream.0 >= (1 << 24)
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
    fn kid(&self, index: usize) -> u64 {
        // validate() bounds epoch to 40 bits. The high bit fixes the RFC header
        // width across senders/epochs; see README's media contract for the layout.
        (1u64 << 56) | (self.epoch << 16) | index as u64
    }
}

/// A single epoch's root. Consumed by the media process after authenticated IPC.
///
/// ```compile_fail
/// fn log_key(key: &rtk_calls::keys::EpochKeys) { println!("{key:?}"); }
/// ```
/// ```compile_fail
/// fn serialize_key(key: &rtk_calls::keys::EpochKeys) { let _ = rtk_codec::to_vec(key); }
/// ```
pub struct EpochKeys {
    context: KeyContext,
    base: Zeroizing<[u8; 32]>,
}
impl EpochKeys {
    /// Run in the daemon after an MLS transaction commits. The call roster must have
    /// advanced to that epoch. Removed and non-participating devices get no handoff.
    pub fn derive<K: MlsKv>(
        call: &Call,
        group: &Group,
        provider: &Provider<'_, K>,
        validation: &Validation<'_>,
        device: DeviceId,
    ) -> Result<Self, Error> {
        call.require_active()?;
        let stream = *call
            .participants()
            .get(&device)
            .ok_or(Error::PolicyDenied)?;
        let snapshot = group.info(provider, validation)?;
        if !snapshot.active || snapshot.space != call.space() {
            return Err(Error::PolicyDenied);
        }
        if snapshot.epoch != call.epoch() {
            return Err(Error::EpochStale);
        }
        // The call's roster holds the members by their places: two of them can have one device number,
        // and with one ordinal they would send under the same keys.
        let members: Vec<_> = call.roster().iter().copied().collect();
        if members.len() != snapshot.members.len() {
            return Err(Error::Malformed);
        }
        let context = KeyContext {
            call: call.id(),
            space: call.space(),
            epoch: snapshot.epoch,
            own_device: device,
            members,
            stream,
        };
        context.validate()?;
        let exported =
            group.export_secret(provider, ExporterPurpose::SFrame, &call.id().0, validation)?;
        let mut base = Zeroizing::new([0; 32]);
        if exported.as_bytes().len() != base.len() {
            return Err(Error::Malformed);
        }
        base.copy_from_slice(exported.as_bytes());
        Ok(Self { context, base })
    }
    pub fn context(&self) -> &KeyContext {
        &self.context
    }

    /// Explicit secret-bearing wire operation: RCE(metadata bytes) followed by the
    /// fixed 32-byte exporter secret. Never serialize or log the returned buffer.
    pub fn encode_handoff(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let metadata = rtk_codec::to_vec(&self.context).map_err(|_| Error::Malformed)?;
        let mut result = Zeroizing::new(Vec::new());
        rtk_codec::write_bytes(&mut result, &metadata);
        result.extend_from_slice(&*self.base);
        Ok(result)
    }
    /// Call only for data received from the authenticated daemon. This parses a
    /// handoff, it does not prove the sender had authority to distribute these keys.
    pub fn decode_handoff(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_HANDOFF {
            return Err(Error::Malformed);
        }
        let mut rest = bytes;
        let meta = rtk_codec::read_bytes(&mut rest).map_err(|_| Error::Malformed)?;
        if rest.len() != 32 {
            return Err(Error::Malformed);
        }
        let context: KeyContext = rtk_codec::from_slice_with_limits(
            meta,
            rtk_codec::Limits {
                max_size: MAX_HANDOFF,
                max_depth: 8,
                max_seq_len: u16::MAX as usize,
            },
        )
        .map_err(|_| Error::Malformed)?;
        context.validate()?;
        let mut base = Zeroizing::new([0; 32]);
        base.copy_from_slice(rest);
        Ok(Self { context, base })
    }
}

/// Endpoint-only SFrame state. A sender counter never resets on rotation; a new
/// process requires a fresh persisted StreamInstance from Call::join.
pub struct MediaCrypto {
    keys: EpochKeys,
    enc: EncryptionKey,
    dec: Vec<DecryptionKey>,
    counter: MonotonicCounter,
    replay: ReplayAttackProtectionStore,
}
impl MediaCrypto {
    pub fn new(keys: EpochKeys) -> Result<Self, Error> {
        keys.context.validate()?;
        let enc = encryption_key(&keys)?;
        let dec = decryption_keys(&keys)?;
        let (first, last) = keys.context.stream.counters();
        Ok(Self {
            keys,
            enc,
            dec,
            counter: MonotonicCounter::with_start_value(first, last),
            replay: ReplayAttackProtectionStore::new(Tolerance::new(64)),
        })
    }
    pub fn context(&self) -> &KeyContext {
        &self.keys.context
    }
    pub fn install_epoch(&mut self, keys: EpochKeys) -> Result<(), Error> {
        if keys.context.call != self.keys.context.call
            || keys.context.space != self.keys.context.space
            || keys.context.own_device != self.keys.context.own_device
            || keys.context.stream != self.keys.context.stream
        {
            return Err(Error::PolicyDenied);
        }
        if keys.context.epoch <= self.keys.context.epoch {
            return Err(Error::EpochStale);
        }
        let enc = encryption_key(&keys)?;
        let dec = decryption_keys(&keys)?;
        self.enc = enc;
        self.dec = dec;
        self.keys = keys; // old base and AEAD key zeroize here; there is no grace-key store
        self.replay.retain(|_| false);
        Ok(())
    }
    pub fn encrypt(&mut self, encoded: &[u8]) -> Result<Vec<u8>, Error> {
        if encoded.len() != FRAME_BYTES {
            return Err(Error::Nonconforming);
        }
        self.encrypt_slot(encoded)
    }
    pub(crate) fn encrypt_slot(&mut self, encoded: &[u8]) -> Result<Vec<u8>, Error> {
        let frame = MediaFrameView::try_new(&mut self.counter, encoded)
            .map_err(|_| Error::CounterExhausted)?;
        let ciphertext = frame.encrypt(&self.enc).map_err(|_| Error::Transport)?;
        Ok(ciphertext.as_ref().to_vec())
    }
    pub fn decrypt(&mut self, bytes: &[u8]) -> Result<(DeviceId, Zeroizing<Vec<u8>>), Error> {
        if bytes.len() != ENCRYPTED_FRAME_BYTES {
            return Err(Error::DecryptFailed);
        }
        let (sender, plaintext) = self.decrypt_slot(bytes)?;
        if plaintext.len() != FRAME_BYTES {
            return Err(Error::DecryptFailed);
        }
        Ok((sender, plaintext))
    }
    pub(crate) fn decrypt_slot(
        &mut self,
        bytes: &[u8],
    ) -> Result<(DeviceId, Zeroizing<Vec<u8>>), Error> {
        let frame = EncryptedFrameView::try_from(bytes).map_err(|_| Error::DecryptFailed)?;
        let kid = frame.header().key_id();
        let index = (kid & 0xffff) as usize;
        if kid != self.keys.context.kid(index) {
            return Err(Error::DecryptFailed);
        }
        let sender = *self
            .keys
            .context
            .members
            .get(index)
            .ok_or(Error::DecryptFailed)?;
        let key = self.dec.get(index).ok_or(Error::DecryptFailed)?;
        let mut plaintext = Zeroizing::new(Vec::new());
        frame
            .validated_decrypt_into(key, &mut *plaintext, &mut self.replay)
            .map_err(|_| Error::DecryptFailed)?;
        Ok((sender, plaintext))
    }
}
fn decryption_keys(keys: &EpochKeys) -> Result<Vec<DecryptionKey>, Error> {
    (0..keys.context.members.len())
        .map(|index| {
            DecryptionKey::derive_from(SUITE, keys.context.kid(index), &*keys.base)
                .map_err(|_| Error::Malformed)
        })
        .collect()
}
fn encryption_key(keys: &EpochKeys) -> Result<EncryptionKey, Error> {
    let index = keys
        .context
        .members
        .binary_search(&keys.context.own_device)
        .map_err(|_| Error::PolicyDenied)?;
    EncryptionKey::derive_from(SUITE, keys.context.kid(index), &*keys.base)
        .map_err(|_| Error::Malformed)
}
