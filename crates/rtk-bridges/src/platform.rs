use crate::{Error, Result};
use rtk_delivery::OutboundKind;
use rtk_types::{Outcome, SecretHandleId, Timestamp};
use serde::{Deserialize, Serialize};

/// The E3 build order. Disabled and deferred platforms are never advertised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    Email,
    Slack,
    Github,
    Discord,
    Sms,
    Teams,
    Voice,
    Matrix,
    Telegram,
}
impl Platform {
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Email => "Email",
            Self::Slack => "Slack",
            Self::Github => "GitHub",
            Self::Discord => "Discord",
            Self::Sms => "SMS",
            Self::Teams => "Microsoft Teams",
            Self::Voice => "Phone calls through Telnyx and the telephone carriers",
            Self::Matrix => "Matrix",
            Self::Telegram => "Telegram",
        }
    }
    pub const ORDER: [Self; 9] = [
        Self::Email,
        Self::Slack,
        Self::Github,
        Self::Discord,
        Self::Sms,
        Self::Teams,
        Self::Voice,
        Self::Matrix,
        Self::Telegram,
    ];
    /// The first wave (PRD §25 E3): the platforms whose notify milestones ship before any
    /// ingest/mirror milestone. Voice waits for call transport and is not a prerequisite.
    pub const FIRST_WAVE: [Self; 6] = [
        Self::Email,
        Self::Slack,
        Self::Github,
        Self::Discord,
        Self::Sms,
        Self::Teams,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Slack => "slack",
            Self::Github => "github",
            Self::Discord => "discord",
            Self::Sms => "sms",
            Self::Teams => "teams",
            Self::Voice => "voice",
            Self::Matrix => "matrix",
            Self::Telegram => "telegram",
        }
    }
    pub const fn compiled(self) -> bool {
        match self {
            Self::Email => cfg!(feature = "email"),
            Self::Slack => cfg!(feature = "slack"),
            Self::Github => cfg!(feature = "github"),
            Self::Discord => cfg!(feature = "discord"),
            Self::Sms => cfg!(feature = "sms"),
            Self::Teams => cfg!(feature = "teams"),
            Self::Voice => cfg!(feature = "voice"),
            Self::Matrix => cfg!(feature = "matrix"),
            Self::Telegram => cfg!(feature = "telegram"),
        }
    }
    pub fn require(self, credential: Option<SecretHandleId>) -> Result<SecretHandleId> {
        if !self.compiled() {
            return Err(Outcome::CapabilityAbsent.into());
        }
        credential.ok_or(Error(Outcome::CapabilityAbsent))
    }
    pub const fn outbound_kind(self) -> OutboundKind {
        match self {
            Self::Email => OutboundKind::BridgeEmail,
            Self::Sms | Self::Voice => OutboundKind::BridgePhone,
            _ => OutboundKind::BridgeChat,
        }
    }
    /// Whether the bridge can say something to one account alone, which linking an account and
    /// starting a conversation need (PRD §17.6). A forge has no private channel to an account, and
    /// a link code said in a comment would let whoever reads it link the account to themselves.
    pub const fn reaches_accounts(self) -> bool {
        matches!(
            self,
            Self::Email | Self::Slack | Self::Discord | Self::Sms | Self::Teams
        )
    }
    /// Whether the platform's API can take back a post. A text message is on the recipient's phone
    /// once it is sent, and a mail in their mailbox: neither has a deletion to request.
    pub const fn deletes_posts(self) -> bool {
        !matches!(self, Self::Email | Self::Sms | Self::Voice)
    }
    pub const fn connection_transport(self) -> &'static str {
        match self {
            Self::Email => "IMAP IDLE",
            Self::Slack => "Socket Mode",
            Self::Discord => "Gateway",
            Self::Matrix => "sync",
            Self::Telegram => "long polling",
            _ => "I-1",
        }
    }
}

/// Evidence references name actual conformance results, never a claim of external review.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Milestone {
    pub platform: Platform,
    pub stage: Stage,
    pub test_record: String,
    pub at: Timestamp,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    NotifyEgress,
    IngestMirror,
}
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct Milestones {
    records: Vec<Milestone>,
}
impl Milestones {
    pub fn record(&mut self, record: Milestone) -> Result<()> {
        if record.test_record.is_empty() || record.test_record.len() > 256 {
            return Err(Outcome::CapabilityAbsent.into());
        }
        if self
            .records
            .iter()
            .any(|r| r.platform == record.platform && r.stage == record.stage)
        {
            return Err(Outcome::CasConflict.into());
        }
        if self.records.last().is_some_and(|r| r.at > record.at) {
            return Err(Outcome::PolicyInputStale.into());
        }
        // Both streams follow the ship order, with unavailable voice excluded from
        // prerequisites. Matrix still precedes Telegram (PRD E3).
        for platform in Platform::ORDER
            .into_iter()
            .take_while(|p| *p != record.platform)
            .filter(|p| *p != Platform::Voice)
        {
            if !self.has(platform, record.stage) {
                return Err(Outcome::CapabilityAbsent.into());
            }
        }
        // Notify milestones ship first and never wait on an ingest/mirror milestone; ingest/mirror
        // follows in the same order (PRD §25 E3). So no ingest/mirror record is accepted until
        // the first wave's whole notify stream has shipped.
        // A telephone call carries no notice, so voice has no notify milestone: SMS serves phones.
        if record.stage == Stage::IngestMirror
            && ((record.platform != Platform::Voice
                && !self.has(record.platform, Stage::NotifyEgress))
                || Platform::FIRST_WAVE
                    .iter()
                    .any(|platform| !self.has(*platform, Stage::NotifyEgress)))
        {
            return Err(Outcome::CapabilityAbsent.into());
        }
        self.records.push(record);
        Ok(())
    }
    pub fn has(&self, platform: Platform, stage: Stage) -> bool {
        self.records
            .iter()
            .any(|r| r.platform == platform && r.stage == stage)
    }
    pub fn records(&self) -> &[Milestone] {
        &self.records
    }
}
