use std::cell::RefCell;

use openmls_rust_crypto::RustCrypto;
use openmls_traits::{OpenMlsProvider, random::OpenMlsRand};
use rtk_crypto::Rng;

use crate::{Error, KvStorage, MlsKv};

/// The randomness seam used by OpenMLS core. RustCrypto's HPKE encapsulation still uses
/// OS entropy internally; tier-2 MLS output is therefore not reproducible from this seed.
pub struct InjectedRand<'a>(RefCell<&'a mut dyn Rng>);
impl OpenMlsRand for InjectedRand<'_> {
    type Error = Error;
    fn random_array<const N: usize>(&self) -> Result<[u8; N], Error> {
        let mut bytes = [0; N];
        self.0
            .try_borrow_mut()
            .map_err(|_| Error::Protocol("RNG borrowed"))?
            .try_fill_bytes(&mut bytes)
            .map_err(|_| Error::Protocol("RNG unavailable"))?;
        Ok(bytes)
    }
    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![0; len];
        self.0
            .try_borrow_mut()
            .map_err(|_| Error::Protocol("RNG borrowed"))?
            .try_fill_bytes(&mut bytes)
            .map_err(|_| Error::Protocol("RNG unavailable"))?;
        Ok(bytes)
    }
}

/// Construct one provider per endpoint transaction, on its owning thread. No transaction is
/// opened or committed here. Roll back on *any* error; publish outputs only after commit.
pub struct Provider<'a, K> {
    crypto: &'a RustCrypto,
    random: InjectedRand<'a>,
    storage: KvStorage<K>,
    pub(crate) transaction_marker: u8,
}
impl<'a, K: MlsKv> Provider<'a, K> {
    pub fn new(crypto: &'a RustCrypto, rng: &'a mut dyn Rng, kv: K) -> Self {
        Self {
            crypto,
            random: InjectedRand(RefCell::new(rng)),
            storage: KvStorage::new(kv),
            transaction_marker: 0,
        }
    }
}
impl<'a, K: MlsKv> OpenMlsProvider for Provider<'a, K> {
    type CryptoProvider = RustCrypto;
    type RandProvider = InjectedRand<'a>;
    type StorageProvider = KvStorage<K>;
    fn crypto(&self) -> &RustCrypto {
        self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        &self.random
    }
    fn storage(&self) -> &KvStorage<K> {
        &self.storage
    }
}
