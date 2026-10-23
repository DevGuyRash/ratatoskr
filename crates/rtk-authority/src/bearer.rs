//! The enrollment bearer that crosses a process boundary (PRD §4.2; spec 02 §3.2).
//!
//! `rtk-identity` keeps [`EnrollmentToken`] opaque: it has no byte form. The token is, by
//! construction, the draw that [`EnrollmentTicket::issue`] takes from the injected RNG right after
//! the ticket ID. A service therefore issues every transportable ticket from an RNG seeded with a
//! fresh 32-byte secret and hands that secret to the holder as the single-use bearer. The holder
//! presents it back with its proof of possession, and [`EnrollmentBearer::token`] replays the
//! issuance to rebuild the exact token. Nothing here weakens the ticket: it is still redeemed once,
//! against its stored digest, by a device that proves possession of its key.
use crate::{Error, Result};
use rtk_crypto::{
    Rng,
    rand_core::{CryptoRng, RngCore, impls},
};
use rtk_identity::{EnrollmentMode, EnrollmentTicket, EnrollmentToken, TicketIssuer};
use rtk_types::{OrgId, Outcome, Timestamp};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// 32 secret bytes. No `Debug`, `Display` or `Serialize`; the bytes this type holds are wiped when
/// it is dropped. (Copies a caller makes of [`Self::as_bytes`], and what the transports that
/// carried the bearer buffered, are the caller's and the transport's; see [`BearerRng`].)
#[derive(ZeroizeOnDrop)]
pub struct EnrollmentBearer(Zeroizing<[u8; 32]>);

/// The stream a ticket is issued from and replayed from: HKDF-SHA-256 blocks keyed by the
/// bearer. Unlike a general-purpose generator it keeps nothing but the key and one block, and
/// wipes both when dropped.
///
/// That is all this type can promise. Each block is derived inside the `hkdf`, `hmac` and `sha2`
/// crates, and this workspace builds `hmac` and `sha2` without their `zeroize` features (`hkdf`
/// has none), so the keyed hash states `hmac` builds from the key, and the stack a derivation
/// ran on, hold key-derived bytes in memory that this code neither owns nor can reach. The
/// bearer is a single-use credential redeemed against a stored digest and a proof of
/// possession, and that residue is what every HKDF call in the workspace leaves; closing it
/// belongs to the crypto owner (`docs/FOLLOWUPS.md`, rtk-authority).
#[derive(ZeroizeOnDrop)]
pub struct BearerRng {
    key: Zeroizing<[u8; 32]>,
    block: Zeroizing<[u8; 32]>,
    #[zeroize(skip)]
    counter: u64,
    #[zeroize(skip)]
    used: usize,
}

impl BearerRng {
    fn new(key: &[u8; 32]) -> Self {
        // Copy into place: building the array first would leave the secret in a stack temporary.
        let mut owned = Zeroizing::new([0; 32]);
        owned.copy_from_slice(key);
        Self {
            key: owned,
            block: Zeroizing::new([0; 32]),
            counter: 0,
            used: 32,
        }
    }
}
impl RngCore for BearerRng {
    fn next_u32(&mut self) -> u32 {
        impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut written = 0;
        while written < dest.len() {
            if self.used == 32 {
                // HKDF-SHA-256 expands 32 bytes without error; there is no failure to report.
                rtk_crypto::hkdf_sha256(
                    b"ratatoskr.authority.enrollment-bearer/1",
                    &*self.key,
                    &self.counter.to_be_bytes(),
                    &mut *self.block,
                )
                .expect("a 32-byte HKDF-SHA-256 expansion");
                self.counter += 1;
                self.used = 0;
            }
            let take = (dest.len() - written).min(32 - self.used);
            dest[written..written + take].copy_from_slice(&self.block[self.used..self.used + take]);
            self.used += take;
            written += take;
        }
    }
    fn try_fill_bytes(
        &mut self,
        dest: &mut [u8],
    ) -> std::result::Result<(), rtk_crypto::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for BearerRng {}

impl EnrollmentBearer {
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill_bytes(seed.as_mut());
        Self(seed)
    }

    /// Rebuild a bearer received over an authenticated private channel.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(Error::Refused(Outcome::Malformed));
        }
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(bytes);
        Ok(Self(seed))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The generator an issuing call must use so that this bearer opens the ticket it creates.
    pub fn rng(&self) -> BearerRng {
        BearerRng::new(&self.0)
    }

    /// The token of the ticket issued from [`Self::rng`]. A bearer that issued no ticket yields a
    /// token whose digest matches nothing, so redemption refuses it.
    pub fn token(&self) -> Result<EnrollmentToken> {
        let (_, token) = EnrollmentTicket::issue_default(
            TicketIssuer::Org(OrgId::from_bytes([0; 16])),
            OrgId::from_bytes([0; 16]),
            None,
            EnrollmentMode::AgentTicket,
            Timestamp::from_millis(0),
            &mut self.rng(),
        )?;
        Ok(token)
    }
}
