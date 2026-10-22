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
use rtk_crypto::{Rng, SeededRng};
use rtk_identity::{EnrollmentMode, EnrollmentTicket, EnrollmentToken, TicketIssuer};
use rtk_types::{OrgId, Outcome, Timestamp};
use zeroize::Zeroizing;

/// 32 secret bytes. No `Debug`, `Display` or `Serialize`.
pub struct EnrollmentBearer(Zeroizing<[u8; 32]>);

impl EnrollmentBearer {
    pub const LEN: usize = 32;

    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill_bytes(seed.as_mut());
        Self(seed)
    }

    /// Rebuild a bearer received over an authenticated private channel.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::Refused(Outcome::Malformed))?;
        Ok(Self(Zeroizing::new(seed)))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The generator an issuing call must use so that this bearer opens the ticket it creates.
    pub fn rng(&self) -> SeededRng {
        SeededRng::from_seed(*self.0)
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
