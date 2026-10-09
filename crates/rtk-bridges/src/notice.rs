//! The closed ≤512-byte schema. No peer-supplied names or content enter this API.
use crate::{Error, Result};
use rtk_types::{Outcome, PrincipalId, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_NOTICE_BYTES: usize = 512;
pub const DERIVED_EVENTS_NOTICE: &str = "Mention and reply events are derived from sealed content.";
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Event {
    NewMessage,
    NewMember,
    Request,
    DecisionPending,
    Digest,
    Mention,
    Reply,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CountBucket {
    #[serde(rename = "1")]
    One,
    #[serde(rename = "2–5")]
    TwoToFive,
    #[serde(rename = "6–20")]
    SixToTwenty,
    #[serde(rename = "more")]
    More,
}
impl CountBucket {
    pub fn of(count: u64) -> Result<Self> {
        match count {
            0 => Err(Outcome::Malformed.into()),
            1 => Ok(Self::One),
            2..=5 => Ok(Self::TwoToFive),
            6..=20 => Ok(Self::SixToTwenty),
            _ => Ok(Self::More),
        }
    }
}
/// Configured by the recipient on its authenticated local endpoint, never from message fields.
#[derive(Clone, Default)]
pub struct LocalAliases {
    spaces: BTreeMap<SpaceId, String>,
    contacts: BTreeMap<PrincipalId, String>,
}
impl LocalAliases {
    pub fn set_space(&mut self, space: SpaceId, own_alias: String) -> Result<()> {
        alias(&own_alias)?;
        self.spaces.insert(space, own_alias);
        Ok(())
    }
    pub fn set_contact(&mut self, principal: PrincipalId, own_alias: String) -> Result<()> {
        alias(&own_alias)?;
        self.contacts.insert(principal, own_alias);
        Ok(())
    }
}
fn alias(value: &str) -> Result<()> {
    if value.is_empty() || value.chars().count() > 32 || value.chars().any(char::is_control) {
        return Err(Outcome::Malformed.into());
    }
    Ok(())
}
/// A locator contains only the SDK's sealed locator syntax. Web forms use an HTTPS origin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Locator(String);
impl Locator {
    pub fn parse(value: String) -> Result<Self> {
        if value.len() > 384 {
            return Err(Outcome::Malformed.into());
        }
        let token = if let Some(token) = value.strip_prefix("ratatoskr:loc/") {
            token.to_owned()
        } else {
            let url = url::Url::parse(&value).map_err(crate::error::malformed)?;
            if url.scheme() != "https"
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.path() != "/r"
                || url.query().is_some()
            {
                return Err(Outcome::Malformed.into());
            }
            url.fragment().ok_or(Error(Outcome::Malformed))?.to_owned()
        };
        let Some((key, sealed)) = token.split_once('.') else {
            return Err(Outcome::Malformed.into());
        };
        if key.is_empty()
            || sealed.is_empty()
            || token
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric() && !b"._-".contains(&b))
            || sealed.contains('.')
        {
            return Err(Outcome::Malformed.into());
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl<'de> Deserialize<'de> for Locator {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        Self::parse(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}
#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OptIns {
    pub mention: bool,
    pub reply: bool,
    pub sender_alias: bool,
}
impl OptIns {
    pub fn allows(self, event: Event) -> bool {
        match event {
            Event::Mention => self.mention,
            Event::Reply => self.reply,
            _ => true,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Notice {
    event: Event,
    space_alias: String,
    count: CountBucket,
    locator: Locator,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_alias: Option<String>,
}
impl Notice {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        aliases: &LocalAliases,
        space: SpaceId,
        event: Event,
        count: u64,
        locator: Locator,
        sender: Option<PrincipalId>,
        opt: OptIns,
    ) -> Result<Self> {
        if !opt.allows(event) {
            return Err(Outcome::DeclinedByRecipientPolicy.into());
        }
        let value = Self {
            event,
            space_alias: aliases
                .spaces
                .get(&space)
                .ok_or(Error(Outcome::PolicyDenied))?
                .clone(),
            count: CountBucket::of(count)?,
            locator,
            sender_alias: if opt.sender_alias {
                sender.and_then(|p| aliases.contacts.get(&p)).cloned()
            } else {
                None
            },
        };
        value.bytes()?;
        Ok(value)
    }
    pub fn bytes(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(crate::error::malformed)?;
        if bytes.len() > MAX_NOTICE_BYTES {
            return Err(Outcome::Malformed.into());
        }
        Ok(bytes)
    }
    pub fn event(&self) -> Event {
        self.event
    }
    pub fn has_sender_alias(&self) -> bool {
        self.sender_alias.is_some()
    }
    pub fn locator(&self) -> &Locator {
        &self.locator
    }
}
