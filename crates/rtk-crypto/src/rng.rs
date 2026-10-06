//! The injected randomness seam.
//!
//! Decision code never draws randomness on its own: it takes `&mut dyn Rng`. Drivers pass
//! [`OsRng`]; the rehearsal harness and tests pass a [`SeededRng`] so runs replay exactly.

use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};

pub use rand_core::OsRng;

/// A cryptographically secure random source (`rand_core` 0.6 `RngCore + CryptoRng`).
///
/// Implemented for every such type, including `dyn Rng` itself, so APIs take `&mut dyn Rng`.
pub trait Rng: RngCore + CryptoRng {}

impl<T: RngCore + CryptoRng + ?Sized> Rng for T {}

/// A deterministic ChaCha20 generator for tests and the rehearsal harness.
///
/// It is a sound CSPRNG only when its seed is secret and used once; with a fixed seed every run
/// produces the same "random" keys, which is the point in a harness and a disaster anywhere else.
pub struct SeededRng(ChaCha20Rng);

impl SeededRng {
    /// A generator determined entirely by `seed`.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        SeededRng(ChaCha20Rng::from_seed(seed))
    }

    /// A generator determined by a small integer seed, for harness runs numbered by seed.
    pub fn from_u64(seed: u64) -> Self {
        SeededRng(ChaCha20Rng::seed_from_u64(seed))
    }
}

impl RngCore for SeededRng {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.try_fill_bytes(dest)
    }
}

impl CryptoRng for SeededRng {}

/// Fill a fixed-size array from `rng`.
pub(crate) fn random_array<const N: usize>(rng: &mut dyn Rng) -> [u8; N] {
    let mut out = [0u8; N];
    rng.fill_bytes(&mut out);
    out
}
