//! URL anatomy: public request targets and zeroizing, client-only fragments.
use crate::{Error, Result};
use age::secrecy::ExposeSecret;
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use rtk_crypto::Rng;
use rtk_net::{Destination, Origin};
use rtk_types::LinkId;
use zeroize::Zeroizing;

pub(crate) fn require_https(origin: &Origin) -> Result<()> {
    // Origin is already canonical and contains only the scheme and authority.
    if !origin.as_str().starts_with("https://") {
        return Err(Error::denied());
    }
    Ok(())
}

fn public_destination(text: &str) -> Result<Destination> {
    let destination = Destination::parse(text)?;
    if destination.protocol() != rtk_net::Protocol::Https || destination.url().contains('?') {
        return Err(Error::denied());
    }
    Ok(destination)
}

/// Public broker/gateway URL. Only an origin and a random identifier can be supplied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicLinkUrl {
    origin: Origin,
    id: LinkId,
    text: String,
}
impl PublicLinkUrl {
    pub fn new(origin: Origin, id: LinkId) -> Result<Self> {
        let text = format!(
            "{}/l/{}",
            origin.as_str(),
            BASE32_NOPAD.encode(id.as_bytes())
        );
        public_destination(&text)?;
        Ok(Self { origin, id, text })
    }
    /// Strict canonical URL; queries, credentials, fragments and extra path segments fail.
    pub fn parse(text: &str) -> Result<Self> {
        let destination = public_destination(text)?;
        let parsed = url::Url::parse(text).map_err(|_| Error::malformed())?;
        let id = parsed
            .path()
            .strip_prefix("/l/")
            .ok_or_else(Error::malformed)?;
        let bytes = BASE32_NOPAD
            .decode(id.as_bytes())
            .map_err(|_| Error::malformed())?;
        let value = Self::new(
            destination.origin().clone(),
            LinkId::from_bytes(bytes.try_into().map_err(|_| Error::malformed())?),
        )?;
        if value.text != text {
            return Err(Error::malformed());
        }
        Ok(value)
    }
    pub fn as_str(&self) -> &str {
        &self.text
    }
    pub fn id(&self) -> LinkId {
        self.id
    }
    pub fn origin(&self) -> &Origin {
        &self.origin
    }
    pub fn destination(&self) -> Result<Destination> {
        Ok(Destination::parse(&self.text)?)
    }
}

/// An object decryption identity and origin pin; never Debug, Display or serializable.
pub struct Fragment {
    pub(crate) identity: age::x25519::Identity,
    origin: Origin,
}
impl Fragment {
    pub fn generate(origin: Origin) -> Self {
        Self {
            identity: rtk_crypto::classic_age_identity(),
            origin,
        }
    }
    pub fn origin(&self) -> &Origin {
        &self.origin
    }
    /// Explicit export for the owner's clipboard or local age identity file.
    pub fn identity_text(&self) -> Zeroizing<String> {
        Zeroizing::new(self.identity.to_string().expose_secret().to_owned())
    }
    pub fn expose_fragment(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "v1.{}.{}",
            BASE64URL_NOPAD.encode(self.origin.as_str().as_bytes()),
            self.identity_text().as_str()
        ))
    }
    pub fn parse(input: &str) -> Result<Self> {
        if input.len() > 1536 {
            return Err(Error::malformed());
        }
        let mut parts = input.split('.');
        if parts.next() != Some("v1") {
            return Err(Error::malformed());
        }
        let origin = BASE64URL_NOPAD
            .decode(parts.next().ok_or_else(Error::malformed)?.as_bytes())
            .map_err(|_| Error::malformed())?;
        let origin = Origin::parse(std::str::from_utf8(&origin).map_err(|_| Error::malformed())?)?;
        require_https(&origin)?;
        let identity = parts
            .next()
            .ok_or_else(Error::malformed)?
            .parse()
            .map_err(|_| Error::malformed())?;
        if parts.next().is_some() {
            return Err(Error::malformed());
        }
        Ok(Self { identity, origin })
    }
    /// Appends only after shortening. The public URL can never obtain the identity.
    pub fn share(&self, public: &str) -> Result<Zeroizing<String>> {
        require_https(&self.origin)?;
        public_destination(public)?;
        let result = Zeroizing::new(format!("{public}#{}", self.expose_fragment().as_str()));
        if result.len() > 2048 {
            return Err(Error::malformed());
        }
        Ok(result)
    }
}

/// Parsed native opening request. The fragment cannot be used as an HTTP request target.
pub struct OpenUrl {
    destination: Destination,
    pub fragment: Fragment,
}
impl OpenUrl {
    pub fn parse(input: &str) -> Result<Self> {
        if input.len() > 2048 {
            return Err(Error::malformed());
        }
        let (public, fragment) = input.split_once('#').ok_or_else(Error::malformed)?;
        let destination = public_destination(public)?;
        Ok(Self {
            destination,
            fragment: Fragment::parse(fragment)?,
        })
    }
    pub fn destination(&self) -> &Destination {
        &self.destination
    }
    /// A shortener may redirect once to the pinned final origin. Redirects never replace or
    /// transmit the original fragment. Cross-origin redirects from the pinned origin fail.
    pub fn redirect(&mut self, location: &str) -> Result<()> {
        if self.verify_final_origin().is_ok() {
            return Err(Error::denied());
        }
        let target = PublicLinkUrl::parse(location)?;
        if target.origin() != self.fragment.origin() {
            return Err(Error::denied());
        }
        self.destination = target.destination()?;
        Ok(())
    }
    pub fn verify_final_origin(&self) -> Result<()> {
        if self.destination.origin() != self.fragment.origin() {
            return Err(Error::denied());
        }
        PublicLinkUrl::parse(self.destination.url())?;
        Ok(())
    }
}

pub fn new_link_id(rng: &mut dyn Rng) -> LinkId {
    let mut bytes = [0; 16];
    rng.fill_bytes(&mut bytes);
    LinkId::from_bytes(bytes)
}
