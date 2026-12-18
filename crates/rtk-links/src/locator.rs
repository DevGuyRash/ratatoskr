//! Local sealed references (PRD §6.12). Resolution grants no authority and performs no network request.
use crate::{Error, Result};
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use rtk_crypto::{AeadKey, AeadNonce, Rng};
pub use rtk_proto::{Locator, LocatorKeyId, LocatorKind, LocatorTarget};
use rtk_types::{HeaderDigest, Outcome};
use zeroize::Zeroizing;

pub struct LocatorKey {
    pub id: LocatorKeyId,
    key: AeadKey,
}
impl LocatorKey {
    /// Distribute the key inside a sealed control message. Members retain old keys on rotation.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut id = [0; 16];
        rng.fill_bytes(&mut id);
        Self {
            id: LocatorKeyId(id),
            key: AeadKey::generate(rng),
        }
    }
    pub fn from_sealed_control(id: LocatorKeyId, key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            id,
            key: AeadKey::from_bytes(key),
        }
    }
    pub fn expose_for_sealed_control(&self) -> &[u8; 32] {
        self.key.expose_secret()
    }
    pub fn seal(&self, target: &LocatorTarget, rng: &mut dyn Rng) -> Result<Locator> {
        let nonce = AeadNonce::random(rng);
        let plain = Zeroizing::new(rtk_codec::to_vec(target)?);
        let mut sealed = nonce.0.to_vec();
        sealed.extend(self.key.seal(&nonce, &self.id.0, &plain)?);
        Ok(Locator {
            key_id: self.id,
            sealed,
        })
    }
    pub fn open(&self, locator: &Locator) -> Result<LocatorTarget> {
        if locator.key_id != self.id || locator.sealed.len() > 1024 {
            return Err(hidden());
        }
        let (nonce, sealed) = locator
            .sealed
            .split_at_checked(rtk_crypto::AEAD_NONCE_LEN)
            .ok_or_else(hidden)?;
        let nonce = AeadNonce(nonce.try_into().map_err(|_| hidden())?);
        let plain = self
            .key
            .open(&nonce, &self.id.0, sealed)
            .or_else(|_| {
                // Older SDK locators authenticated a domain prefix in addition to the key ID.
                let mut aad = b"ratatoskr.locator".to_vec();
                aad.extend_from_slice(&self.id.0);
                self.key.open(&nonce, &aad, sealed)
            })
            .map_err(|_| hidden())?;
        rtk_codec::from_slice(&plain).map_err(|_| hidden())
    }
}

/// Rotation changes only the current key; the caller persists/distributes it sealed and keeps
/// all previous keys. Authority is an authenticated policy decision, never a client flag.
pub fn rotate(current: &mut Vec<LocatorKey>, space_admin: bool, rng: &mut dyn Rng) -> Result<()> {
    if !space_admin {
        return Err(Error::denied());
    }
    current.push(LocatorKey::generate(rng));
    Ok(())
}
pub fn native(locator: &Locator) -> String {
    format!("ratatoskr:loc/{}", fragment(locator))
}
pub fn web(locator: &Locator, origin: &rtk_net::Origin) -> Result<String> {
    crate::urls::require_https(origin)?;
    Ok(format!("{}/r#{}", origin.as_str(), fragment(locator)))
}
fn fragment(locator: &Locator) -> String {
    format!(
        "{}.{}",
        BASE64URL_NOPAD.encode(&locator.key_id.0),
        BASE64URL_NOPAD.encode(&locator.sealed)
    )
}
pub fn parse(input: &str) -> Result<Locator> {
    if input.len() > 2048 {
        return Err(hidden());
    }
    let value = if let Some(value) = input.strip_prefix("ratatoskr:loc/") {
        value
    } else {
        let (public, fragment) = input.split_once('#').ok_or_else(hidden)?;
        let destination = rtk_net::Destination::parse(public).map_err(|_| hidden())?;
        if destination.protocol() != rtk_net::Protocol::Https
            || public != format!("{}/r", destination.origin().as_str())
        {
            return Err(hidden());
        }
        fragment
    };
    let (id, ciphertext) = value.split_once('.').ok_or_else(hidden)?;
    // Accept the original link library's unpadded base32 IDs on read.
    let encoding = match id.len() {
        22 => BASE64URL_NOPAD,
        26 => BASE32_NOPAD,
        _ => return Err(hidden()),
    };
    let key_id = LocatorKeyId(
        encoding
            .decode(id.as_bytes())
            .map_err(|_| hidden())?
            .try_into()
            .map_err(|_| hidden())?,
    );
    let sealed = BASE64URL_NOPAD
        .decode(ciphertext.as_bytes())
        .map_err(|_| hidden())?;
    if !(28..=1024).contains(&sealed.len()) {
        return Err(hidden());
    }
    Ok(Locator { key_id, sealed })
}
/// Facts read locally for this exact target after decryption. Non-members never fetch it.
pub struct TargetState {
    pub target: LocatorTarget,
    pub visible: bool,
    pub burned: bool,
    pub header_digest: HeaderDigest,
    pub superseded: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    Resolved,
    Superseded,
}
impl Resolution {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Superseded => "superseded",
        }
    }
}
pub fn resolve(locator: &Locator, keys: &[LocatorKey], state: &TargetState) -> Result<Resolution> {
    let Some(key) = keys.iter().find(|key| key.id == locator.key_id) else {
        return Err(hidden());
    };
    let Ok(target) = key.open(locator) else {
        return Err(hidden());
    };
    if !state.visible
        || target.space != state.target.space
        || target.kind != state.target.kind
        || target.seq != state.target.seq
    {
        return Err(hidden());
    }
    if state.burned {
        return Err(Error::new(Outcome::TargetBurned, "target burned"));
    }
    if target.header_digest != state.header_digest {
        return Err(Error::new(Outcome::TargetMismatch, "target mismatch"));
    }
    if state.superseded {
        Ok(Resolution::Superseded)
    } else {
        Ok(Resolution::Resolved)
    }
}
fn hidden() -> Error {
    Error::new(Outcome::NotVisible, "locator not visible")
}
