//! PRD §17.6. The closed ≤512-byte schema. No peer-supplied names or content enter this API.
use crate::{Error, Result};
use rtk_types::{Outcome, PrincipalId, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SECRET_PLACEHOLDER: &str = "A sealed secret was shared here. Open it in a native client,";
pub const MAX_NOTICE_BYTES: usize = 512;
pub const DERIVED_EVENTS_NOTICE: &str = "Mention and reply events are derived from sealed content.";
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Event {
    NewMessage,
    Secret,
    NewMember,
    Request,
    DecisionPending,
    Digest,
    Mention,
    Reply,
}
impl Serialize for Event {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl Event {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::NewMessage => "new-message",
            Self::NewMember => "new-member",
            Self::Request => "request",
            Self::DecisionPending => "decision-pending",
            Self::Digest => "digest",
            Self::Mention => "mention",
            Self::Reply => "reply",
        }
    }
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
            0 => Err(Error::malformed()),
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
        check_alias(&own_alias)?;
        self.spaces.insert(space, own_alias);
        Ok(())
    }
    pub fn set_contact(&mut self, principal: PrincipalId, own_alias: String) -> Result<()> {
        check_alias(&own_alias)?;
        self.contacts.insert(principal, own_alias);
        Ok(())
    }
}
/// Whether `value` can be an alias: 1 to 32 characters, none of them a control character.
pub fn check_alias(value: &str) -> Result<()> {
    if value.is_empty() || value.chars().count() > 32 || value.chars().any(char::is_control) {
        return Err(Error::malformed());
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
            return Err(Error::malformed());
        }
        crate::locator::parse(&value).map_err(|_| Error::malformed())?;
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
    pub fn permits(self, event: Event, sender_alias: bool) -> bool {
        self.allows(event) && (!sender_alias || self.sender_alias)
    }
    /// A queued notice can outlive the recipient's previous opt-ins.
    pub fn check_frozen(self, bytes: &[u8]) -> Result<Event> {
        let (event, sender) = validate(bytes)?;
        if !self.permits(event, sender) {
            return Err(Error::new(
                Outcome::DeclinedByRecipientPolicy,
                "notice opt-in",
            ));
        }
        Ok(event)
    }

    pub fn allows(self, event: Event) -> bool {
        match event {
            Event::Mention => self.mention,
            Event::Reply => self.reply,
            _ => true,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Notice(Fields);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(untagged)]
enum Fields {
    Secret {
        placeholder: String,
        locator: Locator,
    },
    Activity {
        event: Event,
        space_alias: String,
        count: CountBucket,
        locator: Locator,
        #[serde(skip_serializing_if = "Option::is_none")]
        sender_alias: Option<String>,
    },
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
            return Err(Error::new(
                Outcome::DeclinedByRecipientPolicy,
                "notice opt-in",
            ));
        }
        // §17.6's secret exception discloses neither aliases nor a count.
        let value = if event == Event::Secret {
            if count != 1 {
                return Err(Error::malformed());
            }
            Self(Fields::Secret {
                placeholder: SECRET_PLACEHOLDER.into(),
                locator,
            })
        } else {
            Self(Fields::Activity {
                event,
                space_alias: aliases.spaces.get(&space).ok_or(Error::denied())?.clone(),
                count: CountBucket::of(count)?,
                locator,
                sender_alias: if opt.sender_alias {
                    sender.and_then(|p| aliases.contacts.get(&p)).cloned()
                } else {
                    None
                },
            })
        };
        value.bytes()?;
        Ok(value)
    }
    pub fn bytes(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| Error::malformed())?;
        if bytes.len() > MAX_NOTICE_BYTES {
            return Err(Error::malformed());
        }
        Ok(bytes)
    }
    pub fn event(&self) -> Event {
        match &self.0 {
            Fields::Activity { event, .. } => *event,
            Fields::Secret { .. } => Event::Secret,
        }
    }
    pub fn has_sender_alias(&self) -> bool {
        matches!(
            &self.0,
            Fields::Activity {
                sender_alias: Some(_),
                ..
            }
        )
    }
    pub fn locator(&self) -> &Locator {
        match &self.0 {
            Fields::Activity { locator, .. } | Fields::Secret { locator, .. } => locator,
        }
    }
}

/// Validate the frozen notice at the outbound boundary. A caller can
/// inspect the event and alias flag but cannot create a Notice this way.
pub fn validate(bytes: &[u8]) -> Result<(Event, bool)> {
    let notice = checked(bytes)?;
    Ok((notice.event(), notice.has_sender_alias()))
}

/// Read the frozen fields on a telephone. Only the recipient’s own aliases enter the text.
pub fn spoken(bytes: &[u8]) -> Result<String> {
    Ok(match checked(bytes)?.0 {
        Fields::Secret {
            placeholder,
            locator,
        } => format!("{placeholder}. Locator {}", locator.as_str()),
        Fields::Activity {
            event,
            space_alias,
            count,
            locator,
            sender_alias,
        } => {
            let count = match count {
                CountBucket::One => "one",
                CountBucket::TwoToFive => "two to five",
                CountBucket::SixToTwenty => "six to twenty",
                CountBucket::More => "more than twenty",
            };
            let sender = sender_alias.map_or_else(String::new, |s| format!(" From {s}."));
            format!(
                "Ratatoskr. {} in {space_alias}. Count {count}.{sender} Locator {}",
                event.as_str(),
                locator.as_str()
            )
        }
    })
}

fn checked(bytes: &[u8]) -> Result<Notice> {
    if bytes.len() > MAX_NOTICE_BYTES {
        return Err(Error::malformed());
    }
    let fields: Fields = serde_json::from_slice(bytes).map_err(|_| Error::malformed())?;
    match &fields {
        Fields::Secret { placeholder, .. } if placeholder != SECRET_PLACEHOLDER => {
            return Err(Error::malformed());
        }
        Fields::Secret { .. } => {}
        Fields::Activity {
            event: Event::Secret,
            ..
        } => return Err(Error::malformed()),
        Fields::Activity {
            space_alias,
            sender_alias,
            ..
        } => {
            check_alias(space_alias)?;
            if let Some(sender) = sender_alias {
                check_alias(sender)?;
            }
        }
    }
    // Accept exactly the bytes the endpoint freezes, including omission
    // of absent fields. Never forward arbitrary padding or alternate forms.
    let notice = Notice(fields);
    if notice.bytes()? != bytes {
        return Err(Error::malformed());
    }
    Ok(notice)
}
