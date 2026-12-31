//! E4 profiles and verified ingest. Provider event ids outside signed bytes never enter dedup
//! identity. GitHub has no signed delivery timestamp: its reviewed profile uses permanent body
//! hash tombstones rather than inventing freshness from an unsigned header.
use crate::{
    Error, Result,
    signing::{self, MacAdapter, MacInput, SigningMode, TrustedKey},
};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{DedupKey, ExternalPayload, Payload, Signed, Statement};
use rtk_types::{DurationMs, Kind, Outcome, Param, Timestamp, WakeLevel, defaults};
use serde::{Deserialize, Serialize};
use std::future::Future;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderSet {
    Standard,
    Svix,
}
impl HeaderSet {
    fn names(self) -> [&'static str; 3] {
        match self {
            Self::Standard => ["webhook-id", "webhook-timestamp", "webhook-signature"],
            Self::Svix => ["svix-id", "svix-timestamp", "svix-signature"],
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scheme {
    Standard {
        mode: SigningMode,
        headers: HeaderSet,
    },
    Github,
    Telnyx,
    Sentry,
    PagerDuty,
    Stripe,
    Linear,
}
impl Scheme {
    fn symmetric(self) -> bool {
        match self {
            Self::Standard { mode, .. } => mode == SigningMode::CompatHmac,
            Self::Telnyx => false,
            Self::Github | Self::Sentry | Self::PagerDuty | Self::Stripe | Self::Linear => true,
        }
    }
    /// Whether each attempt's time is signed. The others sign the body alone.
    fn times_attempts(self) -> bool {
        matches!(self, Self::Standard { .. } | Self::Telnyx | Self::Stripe)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretHolder {
    Source,
    SourceAndMemberCustodian,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventIdentity {
    SignedWebhookId,
    BodyPointer(String),
    SignedBodyHash,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimeFormat {
    Rfc3339,
    UnixSeconds,
    UnixMilliseconds,
    /// Stripe's two kinds of event write it each in its own way.
    UnixSecondsOrRfc3339,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreationTime {
    pub pointer: String,
    pub format: TimeFormat,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Freshness {
    SignedAttemptFiveMinutes,
    BodyHashTombstone,
}
/// Published with a deployment's egress. Trust only after verifying the sender profile's
/// signature against an independently pinned sender profile key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderProfile {
    pub source: String,
    pub scheme: Scheme,
    pub secret_holder: SecretHolder,
    pub event_id: EventIdentity,
    pub creation_time: Option<CreationTime>,
    pub freshness: Freshness,
    pub retry_and_redrive_horizon: Option<DurationMs>,
    pub max_body: u64,
}
impl Statement for SenderProfile {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.webhook.sender-profile", KeyClass::Device)
    }
}
impl SenderProfile {
    pub fn ratatoskr(source: String, mode: SigningMode) -> Self {
        Self {
            source,
            scheme: Scheme::Standard {
                mode,
                headers: HeaderSet::Standard,
            },
            secret_holder: if mode == SigningMode::Ed25519 {
                SecretHolder::Source
            } else {
                SecretHolder::SourceAndMemberCustodian
            },
            event_id: EventIdentity::SignedWebhookId,
            creation_time: Some(CreationTime {
                pointer: "/time".into(),
                format: TimeFormat::Rfc3339,
            }),
            freshness: Freshness::SignedAttemptFiveMinutes,
            retry_and_redrive_horizon: Some(
                defaults::RETRY_HORIZON.saturating_add(defaults::REDRIVE_WINDOW),
            ),
            max_body: defaults::INGEST_BODY_MAX_SIZE,
        }
    }
    /// This profile as an endpoint publishes it.
    pub fn publish(self, signer: &rtk_crypto::SigningKey) -> Result<Published> {
        let signed =
            Signed::sign(self, signer).map_err(|_| Error::policy("sender profile signer"))?;
        let bytes =
            rtk_codec::to_vec(&signed).map_err(|_| Error::malformed("sender profile encoding"))?;
        Ok(Published {
            signed: data_encoding::BASE64URL_NOPAD.encode(&bytes),
            signer: signer.verifying_key().to_bytes(),
        })
    }
    fn validate(&self) -> Result<()> {
        if self.source.is_empty()
            || self.source.len() > 2048
            || self.max_body == 0
            || self.max_body > defaults::INGEST_BODY_DECLARED_MAX
        {
            return Err(Error::malformed("sender profile"));
        }
        if self.scheme.symmetric() != (self.secret_holder == SecretHolder::SourceAndMemberCustodian)
        {
            return Err(Error::policy("profile secret holder mismatch"));
        }
        if matches!(self.event_id, EventIdentity::SignedWebhookId)
            && !matches!(self.scheme, Scheme::Standard { .. })
        {
            return Err(Error::policy("event id is not signed"));
        }
        // These name the event in a header that they do not sign.
        if matches!(
            self.scheme,
            Scheme::Github | Scheme::Sentry | Scheme::Linear
        ) && self.event_id != EventIdentity::SignedBodyHash
        {
            return Err(Error::policy("event id is not signed"));
        }
        let freshness = if self.scheme.times_attempts() {
            Freshness::SignedAttemptFiveMinutes
        } else {
            Freshness::BodyHashTombstone
        };
        if self.freshness != freshness {
            return Err(Error::policy("profile freshness rule"));
        }
        for pointer in self
            .creation_time
            .as_ref()
            .map(|t| &t.pointer)
            .into_iter()
            .chain(match &self.event_id {
                EventIdentity::BodyPointer(p) => Some(p),
                _ => None,
            })
        {
            if !pointer.starts_with('/') || pointer.len() > 256 {
                return Err(Error::malformed("profile JSON pointer"));
            }
        }
        Ok(())
    }
}
/// Cannot be manufactured by deserializing a registrant's unsigned declaration.
#[derive(Clone)]
pub struct VerifiedProfile(SenderProfile);
impl VerifiedProfile {
    pub fn decode_signed(bytes: &[u8], pin: &VerifyingKey) -> Result<Self> {
        let record = rtk_codec::from_slice_with_limits(
            bytes,
            rtk_codec::Limits {
                max_size: 64 * 1024,
                max_depth: 16,
                max_seq_len: 256,
            },
        )
        .map_err(|_| Error::malformed("sender profile encoding"))?;
        Self::from_signed(record, pin)
    }
    pub fn from_signed(profile: Signed<SenderProfile>, pin: &VerifyingKey) -> Result<Self> {
        profile.statement.validate()?;
        profile
            .verify(pin)
            .map_err(|_| Error::signature("sender profile signature"))?;
        Ok(Self(profile.statement))
    }
    /// Reviewed generic Standard Webhooks sender (§25 E4) with an asymmetric `v1a` key: the event ID
    /// and attempt time are signed. A sender that publishes no profile of its own fixes no retry
    /// horizon, so the full deployment retention stays and the registration says so.
    pub fn standard(source: String) -> Result<Self> {
        Self::standard_sender(source, SigningMode::Ed25519, SecretHolder::Source)
    }
    /// The same sender with a symmetric `v1` secret, which its member could forge with too.
    pub fn standard_symmetric(source: String) -> Result<Self> {
        Self::standard_sender(
            source,
            SigningMode::CompatHmac,
            SecretHolder::SourceAndMemberCustodian,
        )
    }
    fn standard_sender(
        source: String,
        mode: SigningMode,
        secret_holder: SecretHolder,
    ) -> Result<Self> {
        let p = SenderProfile {
            source,
            scheme: Scheme::Standard {
                mode,
                headers: HeaderSet::Standard,
            },
            secret_holder,
            event_id: EventIdentity::SignedWebhookId,
            creation_time: None,
            freshness: Freshness::SignedAttemptFiveMinutes,
            retry_and_redrive_horizon: None,
            max_body: defaults::INGEST_BODY_MAX_SIZE,
        };
        p.validate()?;
        Ok(Self(p))
    }
    /// Reviewed GitHub convention: HMAC-SHA256 over the raw body; the delivery id is unsigned.
    pub fn github(source: String) -> Result<Self> {
        let p = SenderProfile {
            source,
            scheme: Scheme::Github,
            secret_holder: SecretHolder::SourceAndMemberCustodian,
            event_id: EventIdentity::SignedBodyHash,
            creation_time: None,
            freshness: Freshness::BodyHashTombstone,
            retry_and_redrive_horizon: None,
            max_body: defaults::INGEST_BODY_DECLARED_MAX,
        };
        p.validate()?;
        Ok(Self(p))
    }
    /// Reviewed Telnyx convention: Ed25519 over `timestamp|raw body`, event id and creation time
    /// in signed JSON data. Horizon remains unknown, so retain the full deployment window.
    pub fn telnyx(source: String) -> Result<Self> {
        let p = SenderProfile {
            source,
            scheme: Scheme::Telnyx,
            secret_holder: SecretHolder::Source,
            event_id: EventIdentity::BodyPointer("/data/id".into()),
            creation_time: Some(CreationTime {
                pointer: "/data/occurred_at".into(),
                format: TimeFormat::Rfc3339,
            }),
            freshness: Freshness::SignedAttemptFiveMinutes,
            retry_and_redrive_horizon: None,
            max_body: defaults::INGEST_BODY_MAX_SIZE,
        };
        p.validate()?;
        Ok(Self(p))
    }
    /// Reviewed Sentry convention: HMAC-SHA256 over the raw body with the integration's client
    /// secret. The request's ID and time stand in headers it does not sign, and it documents no
    /// horizon.
    pub fn sentry(source: String) -> Result<Self> {
        Self::shared(
            source,
            Scheme::Sentry,
            EventIdentity::SignedBodyHash,
            None,
            None,
        )
    }
    /// Reviewed PagerDuty V3 convention: HMAC-SHA256 over the raw body, one for each secret in use,
    /// and the event's ID and time in the body. It tries again for 48 hours.
    pub fn pagerduty(source: String) -> Result<Self> {
        Self::shared(
            source,
            Scheme::PagerDuty,
            EventIdentity::BodyPointer("/event/id".into()),
            Some(("/event/occurred_at", TimeFormat::Rfc3339)),
            Some(DurationMs::from_days(2)),
        )
    }
    /// Reviewed Stripe convention: HMAC-SHA256 over `time.body`, one for each secret in use, and
    /// the event's ID and time in the body. An event can be sent again for 30 days.
    pub fn stripe(source: String) -> Result<Self> {
        Self::shared(
            source,
            Scheme::Stripe,
            EventIdentity::BodyPointer("/id".into()),
            Some(("/created", TimeFormat::UnixSecondsOrRfc3339)),
            Some(DurationMs::from_days(30)),
        )
    }
    /// Reviewed Linear convention: HMAC-SHA256 over the raw body, which says when it was sent. The
    /// delivery's ID is unsigned. Its last attempt comes a little over 7 hours after the first.
    pub fn linear(source: String) -> Result<Self> {
        Self::shared(
            source,
            Scheme::Linear,
            EventIdentity::SignedBodyHash,
            Some(("/webhookTimestamp", TimeFormat::UnixMilliseconds)),
            Some(DurationMs::from_hours(8)),
        )
    }
    fn shared(
        source: String,
        scheme: Scheme,
        event_id: EventIdentity,
        creation_time: Option<(&str, TimeFormat)>,
        retry_and_redrive_horizon: Option<DurationMs>,
    ) -> Result<Self> {
        let p = SenderProfile {
            source,
            scheme,
            secret_holder: SecretHolder::SourceAndMemberCustodian,
            event_id,
            creation_time: creation_time.map(|(pointer, format)| CreationTime {
                pointer: pointer.into(),
                format,
            }),
            freshness: if scheme.times_attempts() {
                Freshness::SignedAttemptFiveMinutes
            } else {
                Freshness::BodyHashTombstone
            },
            retry_and_redrive_horizon,
            max_body: defaults::INGEST_BODY_MAX_SIZE,
        };
        p.validate()?;
        Ok(Self(p))
    }
    pub fn declaration(&self) -> &SenderProfile {
        &self.0
    }
}
/// A deployment's signed profile of its own egress, and the key a registrant takes it from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Published {
    /// The profile as unpadded base64url.
    pub signed: String,
    pub signer: [u8; 32],
}
/// The reviewed sender records shipped so far, in the order of §25 E4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Sender {
    /// Any Standard Webhooks sender that signs with an asymmetric `v1a` key.
    Standard,
    /// Any Standard Webhooks sender that shares a `v1` secret.
    StandardSymmetric,
    Github,
    Telnyx,
    Sentry,
    PagerDuty,
    Stripe,
    Linear,
    /// Signs as Standard Webhooks do, with its signing token (GitLab 19.1).
    Gitlab,
}
impl Sender {
    pub fn from_capability(id: &str) -> Option<Self> {
        match id {
            "rtk.cap.webhook.ingest.standard-webhooks-v1a/1" => Some(Self::Standard),
            "rtk.cap.webhook.ingest.standard-webhooks-v1/1" => Some(Self::StandardSymmetric),
            "rtk.cap.webhook.ingest.github/1" => Some(Self::Github),
            "rtk.cap.webhook.ingest.telnyx/1" => Some(Self::Telnyx),
            "rtk.cap.webhook.ingest.sentry/1" => Some(Self::Sentry),
            "rtk.cap.webhook.ingest.pagerduty/1" => Some(Self::PagerDuty),
            "rtk.cap.webhook.ingest.stripe/1" => Some(Self::Stripe),
            "rtk.cap.webhook.ingest.linear/1" => Some(Self::Linear),
            "rtk.cap.webhook.ingest.gitlab/1" => Some(Self::Gitlab),
            _ => None,
        }
    }
    const fn name(self) -> &'static str {
        match self {
            Self::Standard | Self::StandardSymmetric => "standard-webhooks",
            Self::Github => "github",
            Self::Telnyx => "telnyx",
            Self::Sentry => "sentry",
            Self::PagerDuty => "pagerduty",
            Self::Stripe => "stripe",
            Self::Linear => "linear",
            Self::Gitlab => "gitlab",
        }
    }
    /// Whether the sender signs with a secret it shares with its verifier.
    pub const fn shares_secret(self) -> bool {
        !matches!(self, Self::Standard | Self::Telnyx)
    }
    /// Whether that secret is one the sender made and shows, so that no host can make it.
    pub const fn makes_secret(self) -> bool {
        matches!(
            self,
            Self::Sentry | Self::PagerDuty | Self::Stripe | Self::Linear | Self::Gitlab
        )
    }
    /// The source every event of a registration is recorded under.
    pub fn source(self, registration: rtk_types::RegistrationId) -> String {
        format!("{}/{registration}", self.name())
    }
    /// The ingest registration `source` is that of, whose content [`Sealed::open`] reads.
    pub fn registration(source: &str) -> Option<rtk_types::RegistrationId> {
        let (name, id) = source.split_once('/')?;
        [
            Self::Standard,
            Self::Github,
            Self::Telnyx,
            Self::Sentry,
            Self::PagerDuty,
            Self::Stripe,
            Self::Linear,
            Self::Gitlab,
        ]
        .iter()
        .any(|sender| sender.name() == name)
        .then(|| id.parse().ok())
        .flatten()
    }
    pub fn profile(self, source: String) -> Result<VerifiedProfile> {
        match self {
            Self::Standard => VerifiedProfile::standard(source),
            Self::StandardSymmetric | Self::Gitlab => VerifiedProfile::standard_symmetric(source),
            Self::Github => VerifiedProfile::github(source),
            Self::Telnyx => VerifiedProfile::telnyx(source),
            Self::Sentry => VerifiedProfile::sentry(source),
            Self::PagerDuty => VerifiedProfile::pagerduty(source),
            Self::Stripe => VerifiedProfile::stripe(source),
            Self::Linear => VerifiedProfile::linear(source),
        }
    }
    /// The profile of a sender that may have published its own, for the registration whose events are
    /// recorded under `source`. The sender signs as the registrant said it does, with its own terms.
    pub fn declared(
        self,
        source: String,
        published: Option<&Published>,
    ) -> Result<VerifiedProfile> {
        let reviewed = self.profile(source)?;
        let Some(Published { signed, signer }) = published else {
            return Ok(reviewed);
        };
        let bytes = data_encoding::BASE64URL_NOPAD
            .decode(signed.as_bytes())
            .map_err(|_| Error::malformed("sender profile encoding"))?;
        let pin = VerifyingKey::from_bytes(signer).map_err(|_| Error::malformed("profile key"))?;
        let mut profile = VerifiedProfile::decode_signed(&bytes, &pin)?;
        if profile.0.scheme != reviewed.0.scheme {
            return Err(Error::malformed(
                "the sender's profile names another scheme",
            ));
        }
        profile.0.source = reviewed.0.source;
        Ok(profile)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Placement {
    Member {
        member_controlled_domain: bool,
        tls_passthrough: bool,
        host_holds_secret: bool,
    },
    Host,
}
/// Ordered by trust: what the host alone vouches for ranks below what a member verified (§17.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provenance {
    HostAsserted,
    MemberVerified,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Forgeability {
    SourceKeyHolder,
    SourceAndMember,
    Host,
}
impl Forgeability {
    /// How a person is told who could have made a message up.
    pub const fn statement(self) -> &'static str {
        match self {
            Self::SourceKeyHolder => "forgeable only by the source's key holder",
            Self::SourceAndMember => "forgeable by the source and the member",
            Self::Host => "forgeable by the host",
        }
    }
}
/// Registration identity and capability lineage, retained for authority-feed removals.
#[derive(Clone, Serialize, Deserialize)]
pub struct IngestConfig {
    pub id: rtk_types::RegistrationId,
    pub registrant: rtk_types::PrincipalId,
    pub device: rtk_types::DeviceId,
    pub space: rtk_types::SpaceId,
    pub capability: rtk_proto::CapabilityRef,
    /// Origin only. The callback path is derived from `id`; source credentials never enter it.
    pub origin: String,
}
#[derive(Clone)]
pub struct IngestRegistration {
    operational: rtk_types::OperationalDefaults,
    config: IngestConfig,
    removed: bool,
    profile: VerifiedProfile,
    placement: Placement,
    retention: DurationMs,
    keys: Vec<TrustedKey>,
}
impl IngestRegistration {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: IngestConfig,
        profile: VerifiedProfile,
        placement: Placement,
        host_confidential: bool,
        right: core::result::Result<(), Outcome>,
        deployment_retention: DurationMs,
        keys: Vec<TrustedKey>,
    ) -> Result<Self> {
        // C1 permits an adapter's signed declaration to select a larger default body
        // (up to 25 MiB). An explicit deployment cap uses new_with_defaults instead.
        let settings = rtk_types::OperationalDefaults {
            ingest_body_max_size: profile.0.max_body,
            ..Default::default()
        };
        Self::new_with_defaults(
            config,
            profile,
            placement,
            host_confidential,
            right,
            deployment_retention,
            keys,
            settings,
        )
    }
    /// PRD §25 C1: the durable-accept deadline, body cap and signature window are
    /// deployment inputs, while the signed sender profile remains a separate ceiling.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_defaults(
        config: IngestConfig,
        profile: VerifiedProfile,
        placement: Placement,
        host_confidential: bool,
        right: core::result::Result<(), Outcome>,
        deployment_retention: DurationMs,
        keys: Vec<TrustedKey>,
        operational: rtk_types::OperationalDefaults,
    ) -> Result<Self> {
        operational
            .validate()
            .map_err(|o| Error::new(o, "operational settings"))?;
        right.map_err(|o| Error::new(o, "webhook:register:ingest"))?;
        let destination = crate::registration::https_with_defaults(&config.origin, &operational)?;
        if config.origin.trim_end_matches('/') != destination.origin().as_str() {
            return Err(Error::policy(
                "ingest callback must be a credential-free origin",
            ));
        }
        match placement {
            Placement::Host if host_confidential => return Err(Error::prohibited("PC-75")),
            Placement::Member {
                member_controlled_domain,
                tls_passthrough,
                host_holds_secret,
            } if !member_controlled_domain || !tls_passthrough || host_holds_secret => {
                return Err(Error::policy(
                    "I-1 requires member domain and TLS passthrough",
                ));
            }
            _ => {}
        }
        if keys.is_empty() || keys.len() > 16 {
            return Err(Error::malformed("ingest trusted keys"));
        }
        let symmetric = profile.0.secret_holder == SecretHolder::SourceAndMemberCustodian;
        if keys
            .iter()
            .any(|k| matches!(k, TrustedKey::CompatHmac(_)) != symmetric)
        {
            return Err(Error::policy("profile key scheme mismatch"));
        }
        let required = profile
            .0
            .retry_and_redrive_horizon
            .unwrap_or_default()
            .checked_add(operational.signature_freshness)
            .ok_or_else(|| Error::bound(Param::DedupRetention))?;
        // Where the source does not say for how long it sends again, the shipped retention is the least.
        let least = match profile.0.retry_and_redrive_horizon {
            Some(_) => defaults::DEDUP_RETENTION_FLOOR,
            None => defaults::DEDUP_RETENTION,
        };
        let retention = deployment_retention.max(least).max(required);
        defaults::check_dedup_retention(
            retention,
            profile.0.retry_and_redrive_horizon.unwrap_or_default(),
            operational.signature_freshness,
        )
        .map_err(|o| Error::new(o, "ingest retention"))?;
        Ok(Self {
            operational,
            config,
            removed: false,
            profile,
            placement,
            retention,
            keys,
        })
    }
    pub fn config(&self) -> &IngestConfig {
        &self.config
    }
    pub fn url(&self) -> String {
        format!(
            "{}/ratatoskr-ingest/{}",
            self.config.origin.trim_end_matches('/'),
            self.config.id
        )
    }
    /// Display the authenticated provider contract before registration is accepted.
    pub fn declaration_text(&self) -> String {
        let p = &self.profile.0;
        format!(
            "source: {}; signature: {:?}; secret holder: {:?}; event ID: {:?}; freshness: {:?}; retry/redrive horizon: {}; max body: {} bytes; {}; {}",
            p.source,
            p.scheme,
            p.secret_holder,
            p.event_id,
            p.freshness,
            p.retry_and_redrive_horizon.map_or_else(
                || "retry horizon unknown".into(),
                |h| format!("{} ms", h.as_millis())
            ),
            p.max_body,
            self.disclosure(),
            self.forgeability().statement()
        )
    }
    pub async fn remove(
        &mut self,
        journal: &impl crate::registration::RegistrationJournal,
    ) -> Result<()> {
        let event = rtk_proto::AuthorityEvent::RegistrationRemoved {
            space: self.config.space,
            registration: self.config.id,
            kind: rtk_proto::RegistrationKind::Webhook,
        };
        journal.remove(&event).await?;
        self.removed = true;
        Ok(())
    }
    pub fn apply_authority(&mut self, event: &rtk_proto::AuthorityEvent) {
        self.removed |= crate::registration::removes_registration(
            event,
            self.config.id,
            self.config.space,
            self.config.registrant,
            self.config.device,
        );
    }
    pub fn retention(&self) -> DurationMs {
        self.retention
    }
    pub fn horizon_label(&self) -> Option<&'static str> {
        self.profile
            .0
            .retry_and_redrive_horizon
            .is_none()
            .then_some("retry horizon unknown")
    }
    pub fn provenance(&self) -> Provenance {
        if self.placement == Placement::Host {
            Provenance::HostAsserted
        } else {
            Provenance::MemberVerified
        }
    }
    pub fn forgeability(&self) -> Forgeability {
        if self.placement == Placement::Host {
            Forgeability::Host
        } else if self.profile.0.secret_holder == SecretHolder::SourceAndMemberCustodian {
            Forgeability::SourceAndMember
        } else {
            Forgeability::SourceKeyHolder
        }
    }
    pub fn disclosure(&self) -> &'static str {
        match self.placement {
            Placement::Host => {
                "verified by the host, not by a member; the host sees every inbound payload (a labeled downgrade, path 4)"
            }
            _ => "the host sees the SNI, IP addresses, and sizes",
        }
    }
    /// An event the host says it verified, at its member (I-2). The member has only the host's
    /// word, and the event says so wherever it goes.
    pub fn host_asserted(
        &self,
        event_id: String,
        body: Zeroizing<Vec<u8>>,
        received_at: Timestamp,
    ) -> Result<VerifiedIngest> {
        if self.removed || self.placement != Placement::Host {
            return Err(Error::policy("host-asserted ingest"));
        }
        if event_id.is_empty() || event_id.len() > 512 {
            return Err(Error::malformed("event id"));
        }
        let source = &self.profile.0.source;
        Ok(VerifiedIngest {
            dedup_key: dedup_key(source, &event_id)?,
            payload: ExternalPayload {
                source: source.clone(),
                event_id,
                content: body.to_vec(),
                received_at,
            },
            provenance: self.provenance(),
            forgeability: self.forgeability(),
            expires: None,
        })
    }
    pub async fn verify(
        &self,
        headers: &http::HeaderMap,
        body: Zeroizing<Vec<u8>>,
        now: Timestamp,
        mac: &impl MacAdapter,
        compute: &rtk_crypto::ComputePool,
    ) -> Result<VerifiedIngest> {
        if self.removed {
            return Err(Error::policy("ingest registration removed"));
        }
        let p = &self.profile.0;
        if body.len() as u64 > p.max_body.min(self.operational.ingest_body_max_size) {
            return Err(Error::bound(Param::IngestBodyMaxSize));
        }
        let signed_id = match p.scheme {
            Scheme::Standard { headers: names, .. } => {
                let [id, ts, sig] = names.names();
                Some(
                    signing::verify_with_freshness(
                        signing::header(headers, id)?,
                        signing::header(headers, ts)?,
                        signing::header(headers, sig)?,
                        &body,
                        &self.keys,
                        now,
                        self.operational.signature_freshness,
                        mac,
                        compute,
                    )
                    .await?
                    .webhook_id,
                )
            }
            Scheme::Github => {
                self.shared_tag(
                    headers,
                    ("x-hub-signature-256", "sha256="),
                    MacInput::Body { body: &body },
                    mac,
                )
                .await?;
                None
            }
            Scheme::Sentry => {
                self.shared_tag(
                    headers,
                    ("sentry-hook-signature", ""),
                    MacInput::Body { body: &body },
                    mac,
                )
                .await?;
                None
            }
            Scheme::PagerDuty => {
                self.shared_tag(
                    headers,
                    ("x-pagerduty-signature", "v1="),
                    MacInput::Body { body: &body },
                    mac,
                )
                .await?;
                None
            }
            Scheme::Linear => {
                self.shared_tag(
                    headers,
                    ("linear-signature", ""),
                    MacInput::Body { body: &body },
                    mac,
                )
                .await?;
                None
            }
            Scheme::Stripe => {
                const HEADER: &str = "stripe-signature";
                let timestamp = signing::header(headers, HEADER)?
                    .split(',')
                    .find_map(|entry| entry.trim().strip_prefix("t="))
                    .ok_or_else(|| Error::signature("Stripe signature time"))?;
                if !signing::fresh_for(
                    signing::parse_timestamp(timestamp)?,
                    now,
                    self.operational.signature_freshness,
                ) {
                    return Err(Error::signature("Stripe freshness"));
                }
                let input = MacInput::Stripe {
                    timestamp,
                    body: &body,
                };
                self.shared_tag(headers, (HEADER, "v1="), input, mac)
                    .await?;
                None
            }
            Scheme::Telnyx => {
                let timestamp = signing::header(headers, "telnyx-timestamp")?;
                if !signing::fresh_for(
                    signing::parse_timestamp(timestamp)?,
                    now,
                    self.operational.signature_freshness,
                ) {
                    return Err(Error::signature("Telnyx freshness"));
                }
                let bytes = data_encoding::BASE64
                    .decode(signing::header(headers, "telnyx-signature-ed25519")?.as_bytes())
                    .map_err(|_| Error::signature("Telnyx signature encoding"))?;
                let signature = ed25519_dalek::Signature::from_slice(&bytes)
                    .map_err(|_| Error::signature("Telnyx signature length"))?;
                let mut content = Zeroizing::new(format!("{timestamp}|").into_bytes());
                content.extend_from_slice(&body);
                let keys = self.keys.clone();
                if !compute
                    .submit(move || {
                        keys.iter().any(|key| match key {
                            TrustedKey::Ed25519(k) => {
                                k.0.verify_strict(&content, &signature).is_ok()
                            }
                            _ => false,
                        })
                    })
                    .map_err(Error::from)?
                    .await
                    .map_err(Error::from)?
                {
                    return Err(Error::signature("Telnyx signature"));
                }
                None
            }
        };
        let registration = self.clone();
        compute
            .submit(move || registration.finish(body, signed_id, now))
            .map_err(Error::from)?
            .await
            .map_err(Error::from)?
    }
    /// Judge the hexadecimal tags that the header `name` lists behind `prefix`, separated by commas.
    /// A sender that changes its secret sends one for each. Other entries are not signatures.
    async fn shared_tag(
        &self,
        headers: &http::HeaderMap,
        (name, prefix): (&str, &str),
        input: MacInput<'_>,
        mac: &impl MacAdapter,
    ) -> Result<()> {
        let tags: Vec<Vec<u8>> = signing::header(headers, name)?
            .split(',')
            .filter_map(|entry| entry.trim().strip_prefix(prefix))
            .filter_map(|tag| data_encoding::HEXLOWER.decode(tag.as_bytes()).ok())
            .filter(|tag| tag.len() == 32)
            .take(signing::MAX_SIGNATURE_ENTRIES)
            .collect();
        for key in &self.keys {
            if let TrustedKey::CompatHmac(handle) = key {
                for tag in &tags {
                    if mac.verify(*handle, input, tag).await? {
                        return Ok(());
                    }
                }
            }
        }
        Err(Error::signature("shared-secret signature"))
    }
    fn finish(
        &self,
        body: Zeroizing<Vec<u8>>,
        signed_id: Option<String>,
        now: Timestamp,
    ) -> Result<VerifiedIngest> {
        let p = &self.profile.0;
        // Only parse JSON after authentication. Recursion remains bounded by serde_json.
        let json = match serde_json::from_slice::<serde_json::Value>(&body) {
            Ok(json) => json,
            Err(_)
                if p.creation_time.is_none()
                    && !matches!(p.event_id, EventIdentity::BodyPointer(_)) =>
            {
                serde_json::Value::Null
            }
            Err(_) => return Err(Error::malformed("ingest JSON")),
        };
        let creation = p
            .creation_time
            .as_ref()
            .map(|field| creation(&json, field))
            .transpose()?;
        if let Some(created) = creation
            && (created > now.saturating_add(self.operational.signature_freshness)
                || now >= created.saturating_add(self.retention))
        {
            return Err(Error::new(
                Outcome::PolicyInputStale,
                "signed creation time outside retention",
            ));
        }
        let id = match &p.event_id {
            EventIdentity::SignedWebhookId => {
                signed_id.ok_or_else(|| Error::policy("unsigned event id"))?
            }
            EventIdentity::BodyPointer(pointer) => json
                .pointer(pointer)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty() && s.len() <= 512)
                .ok_or_else(|| Error::malformed("signed event id"))?
                .to_owned(),
            EventIdentity::SignedBodyHash => {
                data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&body))
            }
        };
        let dedup_key = dedup_key(&p.source, &id)?;
        let expires = creation
            .map(|t| {
                t.checked_add(self.retention)
                    .ok_or_else(|| Error::bound(Param::DedupRetention))
            })
            .transpose()?;
        Ok(VerifiedIngest {
            payload: ExternalPayload {
                source: p.source.clone(),
                event_id: id,
                content: body.to_vec(),
                received_at: now,
            },
            provenance: self.provenance(),
            forgeability: self.forgeability(),
            dedup_key,
            expires,
        })
    }
}
fn dedup_key(source: &str, event_id: &str) -> Result<DedupKey> {
    rtk_proto::tagged_digest("ratatoskr.ingest", &(source, event_id))
        .map(DedupKey)
        .map_err(|_| Error::malformed("dedup identity"))
}
/// What an ingested message's sealed content says of itself.
pub struct Sealed {
    pub provenance: Provenance,
    pub forgeability: Forgeability,
    pub body: Vec<u8>,
}
impl Sealed {
    /// Read the content of a message whose source is an ingest registration's. Content a bridge
    /// carried has no such wrapper, and must not be asked for one.
    pub fn open(content: &[u8]) -> Result<Self> {
        let body: ProvenanceBody = rtk_codec::from_slice_with_limits(
            content,
            rtk_codec::Limits {
                max_size: rtk_proto::MAX_FRAME_LEN,
                max_depth: 8,
                max_seq_len: rtk_proto::MAX_FRAME_LEN,
            },
        )
        .map_err(|_| Error::malformed("ingest provenance"))?;
        Ok(Self {
            provenance: body.provenance,
            forgeability: body.forgeability,
            body: body.body,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvenanceBody {
    provenance: Provenance,
    forgeability: Forgeability,
    trust: String,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}
fn creation(json: &serde_json::Value, field: &CreationTime) -> Result<Timestamp> {
    let value = json
        .pointer(&field.pointer)
        .ok_or_else(|| Error::malformed("signed creation time missing"))?;
    let format = match field.format {
        TimeFormat::UnixSecondsOrRfc3339 if value.is_string() => TimeFormat::Rfc3339,
        TimeFormat::UnixSecondsOrRfc3339 => TimeFormat::UnixSeconds,
        format => format,
    };
    match format {
        TimeFormat::Rfc3339 => crate::cloudevents::parse_timestamp(
            value
                .as_str()
                .ok_or_else(|| Error::malformed("signed creation time"))?,
        ),
        _ => {
            let n = value
                .as_u64()
                .ok_or_else(|| Error::malformed("signed creation time"))?;
            let n = if format == TimeFormat::UnixSeconds {
                n.checked_mul(1000)
                    .ok_or_else(|| Error::malformed("creation time overflow"))?
            } else {
                n
            };
            Ok(Timestamp::from_millis(n))
        }
    }
}
/// Private construction ensures durable accept sees only authenticated, replay-checked bytes.
/// The final member-sealed content includes provenance and forgeability alongside the body.
pub struct VerifiedIngest {
    payload: ExternalPayload,
    provenance: Provenance,
    forgeability: Forgeability,
    dedup_key: DedupKey,
    expires: Option<Timestamp>,
}
impl VerifiedIngest {
    pub fn provenance(&self) -> Provenance {
        self.provenance
    }
    pub fn forgeability(&self) -> Forgeability {
        self.forgeability
    }
    pub fn dedup_key(&self) -> DedupKey {
        self.dedup_key
    }
    /// None means a non-expiring hash tombstone: no authenticated creation time exists to
    /// distinguish an old event after the ordinary retention window.
    pub fn dedup_expires(&self) -> Option<Timestamp> {
        self.expires
    }
    pub fn payload(&self) -> &ExternalPayload {
        &self.payload
    }
    pub fn kind(&self) -> Kind {
        Kind::External
    }
    pub fn granted_wake(
        &self,
        requested: WakeLevel,
        ingest_member_ceiling: WakeLevel,
    ) -> WakeLevel {
        requested.min(ingest_member_ceiling)
    }
    pub fn into_payload(mut self) -> Result<Payload> {
        let body = std::mem::take(&mut self.payload.content);
        self.wrapped(body)
    }
    /// The same for an event that may be too large for a message's own words. Such a body is given
    /// back, to go with the message as its only attachment, and the message says so.
    pub fn into_payload_within(mut self, bytes: usize) -> Result<(Payload, Option<Vec<u8>>)> {
        if self.payload.content.len() <= bytes {
            return Ok((self.into_payload()?, None));
        }
        let body = std::mem::take(&mut self.payload.content);
        let words = format!("The event has {} bytes. It is the attachment.", body.len());
        Ok((self.wrapped(words.into_bytes())?, Some(body)))
    }
    fn wrapped(mut self, body: Vec<u8>) -> Result<Payload> {
        let wrapped = rtk_codec::to_vec(&ProvenanceBody {
            provenance: self.provenance,
            forgeability: self.forgeability,
            trust: "untrusted".into(),
            body,
        })
        .map_err(|_| Error::malformed("ingest provenance encoding"))?;
        self.payload.content = wrapped;
        Ok(Payload::External(self.payload))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acceptance {
    pub key: DedupKey,
    pub duplicate: bool,
}
/// The member assembler seals kind `external`, atomically stores it with this dedup key and
/// queues further processing. The return is a durable acceptance, never just a queued write.
pub trait DurableAccept: Send + Sync {
    fn accept(&self, event: VerifiedIngest) -> impl Future<Output = Result<Acceptance>> + Send;
}
/// The whole signature/accept path has a three-second HTTP budget. Expensive processing is
/// downstream of the durable inbox. On cancellation/timeout no success is acknowledged; a
/// retry uses the same key even if a commit raced the timeout.
pub async fn receive(
    registration: &IngestRegistration,
    headers: &http::HeaderMap,
    body: Zeroizing<Vec<u8>>,
    now: Timestamp,
    mac: &impl MacAdapter,
    store: &impl DurableAccept,
    compute: &rtk_crypto::ComputePool,
) -> Result<Acceptance> {
    tokio::time::timeout(
        std::time::Duration::from_millis(registration.operational.ingest_ack_deadline.as_millis()),
        async {
            let event = registration
                .verify(headers, body, now, mac, compute)
                .await?;
            store.accept(event).await
        },
    )
    .await
    .map_err(|_| Error::new(Outcome::TimedOut, "ingest durable acceptance deadline"))?
}
