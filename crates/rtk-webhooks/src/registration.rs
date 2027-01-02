//! Registrations and origin challenge lifecycle. Auth facts are supplied by the owning
//! broker/endpoint's authenticated policy projection, never deserialized from a registrant.
use crate::{Error, Result, signing::SigningMode};
use rtk_crypto::{KeyClass, Rng, SigningKey, StatementClass};
use rtk_net::{Destination, HttpRequest, Limits, Network, Protocol, SendProgress};
use rtk_proto::{AuthorityEvent, Signed, Statement};
use rtk_types::{
    DeviceId, DurationMs, Generation, OperatingParty, Outcome, PrincipalId, RegistrationId,
    SpaceId, Timestamp, defaults,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, future::Future};
use zeroize::Zeroizing;

pub const LOSS_OF_CONTROL: &str =
    "this sink keeps what it receives. A burn-by hint is advisory, with no bound.";
pub const RETENTION_NOTICE: &str = "A sink's own retention cannot be controlled. A burn during delivery can expose bytes for up to the burn feed staleness bound plus transmission time.";
/// What a sink can do with a ping (PRD §17.3 "Ping webhook").
pub const PING_NOTICE: &str = "A ping is a signal and authorizes nothing: whoever reads the space after it needs their own access, through a gateway their own delegate capability.";
/// The least time for which a sink keeps the event IDs it has seen (PRD §17.3 "Replay inside the
/// window"). One that is redriven comes under its old ID later than that.
pub const SINK_KEEPS_IDS: rtk_types::DurationMs = rtk_types::DurationMs::from_millis(
    rtk_types::defaults::RETRY_HORIZON.as_millis()
        + rtk_types::defaults::SIGNATURE_FRESHNESS.as_millis(),
);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    MemberDelivery,
    Ping,
    Egress,
    Ingest,
}
impl Kind {
    pub const fn right(self) -> &'static str {
        match self {
            Self::MemberDelivery => "own-device",
            Self::Ping => "webhook:register:ping",
            Self::Egress => "webhook:register:egress",
            Self::Ingest => "webhook:register:ingest",
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectScope {
    Notify,
    Page,
    Deploy,
    Billing,
    #[default]
    Unknown,
}
impl EffectScope {
    pub const fn required_right(self) -> Option<&'static str> {
        match self {
            Self::Page | Self::Deploy => Some("act"),
            Self::Billing => Some("spend"),
            _ => None,
        }
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stance {
    #[default]
    AtMostOnce,
    /// E3 at-most-once, retaining the reason for approval and Explain (§10.2).
    ShortWindow {
        offered: DurationMs,
        horizon: DurationMs,
    },
    DuplicateTolerant,
    E2 {
        lookup_url: String,
        idempotency_window: DurationMs,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub id: RegistrationId,
    pub kind: Kind,
    pub registrant: PrincipalId,
    pub device: DeviceId,
    pub space: SpaceId,
    pub space_handle: String,
    pub sink_url: String,
    pub sink_generation: Generation,
    /// Capability lineage recorded by the assembler, re-evaluated on every send.
    pub capability: rtk_proto::CapabilityRef,
    pub scope: EffectScope,
    pub stance: Stance,
    pub selector: String,
    pub expires: Timestamp,
    pub signing_mode: SigningMode,
    /// Who runs an egress sink, and on whose infrastructure, as its registrant declares. A sink
    /// without a named operator counts as the host’s (§3.4, §23.3).
    pub operator: Option<OperatingParty>,
    pub infrastructure: Option<OperatingParty>,
}
impl Config {
    /// Insert this destination into the member's signed `EgressDeclaration`. Who runs the sink, its
    /// scope and the registration's identity are visible in the plaintext inventory; the full URL
    /// stays in the sealed declaration/local registration, not a broker-visible effect record.
    pub fn inventory_destination(&self) -> Result<rtk_labels::inventory::Destination> {
        use rtk_labels::inventory::{Destination, DestinationId, DestinationKind};
        if self.kind != Kind::Egress {
            return Err(Error::policy("only egress is a plaintext recipient"));
        }
        let mut destination = Destination {
            id: DestinationId([0; 16]),
            name: format!(
                "webhook {} ({}), effect scope {:?}",
                self.id,
                self.recipient(),
                self.scope
            ),
            kind: DestinationKind::EgressWebhook,
            placement: self.placement(),
        };
        destination.id = destination
            .expected_id()
            .map_err(|_| Error::malformed("inventory destination"))?;
        Ok(destination)
    }

    /// Where an egress sink stands to the host. It is outside the member's own trust domain
    /// whoever runs it.
    pub fn placement(&self) -> rtk_labels::inventory::Placement {
        rtk_labels::inventory::Placement::Service {
            operator: self.operator.clone(),
            infrastructure: self.infrastructure.clone(),
        }
    }
    /// Who receives what the sink is sent, in the words every member is shown.
    fn recipient(&self) -> String {
        match (&self.operator, &self.infrastructure) {
            (None, _) => "an undeclared operator, counted as the host".into(),
            (operator, infrastructure) => {
                let party = |party: &Option<OperatingParty>| {
                    party.as_ref().map_or_else(
                        || "undeclared".to_owned(),
                        |party| format!("{:?}", party.as_str()),
                    )
                };
                format!(
                    "operator {}, infrastructure {}, as its registrant declares",
                    party(operator),
                    party(infrastructure)
                )
            }
        }
    }
    /// What the space is asked to approve of an egress webhook, and later told of it: fixed
    /// wording around this configuration's own typed facts (§6.9, §17.3 "Who can register").
    pub fn approval_text(&self) -> Result<String> {
        let selector: crate::selector::Selector = self.selector.parse()?;
        let mut text = format!(
            "approves future deliveries matching {selector} until {}. Sink: {}. Run by: {}. Declared external effect scope: {:?}. Signing: {}. {LOSS_OF_CONTROL} {RETENTION_NOTICE}",
            crate::cloudevents::format_timestamp(self.expires)?,
            https(&self.sink_url)?.url(),
            self.recipient(),
            self.scope,
            self.signing_mode.label(),
        );
        if self.scope == EffectScope::Unknown {
            text.push_str(" this sink may treat deliveries as authority");
        }
        match &self.stance {
            Stance::AtMostOnce => text.push_str(" E3 at-most-once."),
            Stance::ShortWindow { .. } => {
                if let Some(reason) = self.stance.downgrade_reason() {
                    text.push(' ');
                    text.push_str(&reason);
                }
            }
            Stance::DuplicateTolerant => text.push_str(" duplicates possible"),
            Stance::E2 {
                lookup_url,
                idempotency_window,
            } => text.push_str(&format!(
                " An unclear delivery is looked up at {} and sent again under the same event ID, which the sink is declared to honor for {} days.",
                https(lookup_url)?.url(),
                idempotency_window.as_millis() / DurationMs::from_days(1).as_millis(),
            )),
        }
        Ok(text)
    }
}
/// All decisions include the kind-specific right and the bearer/link ceiling check.
pub struct RegistrationChecks {
    pub right: core::result::Result<(), Outcome>,
    pub space_allows: core::result::Result<(), Outcome>,
    pub standing_approval: core::result::Result<(), Outcome>,
    pub scope_right_and_approval: core::result::Result<(), Outcome>,
    pub own_device: bool,
}
/// Assembly seam: seal and durably publish the declaration/inventory, and commit removals
/// through the independent authority journal before returning. No egress URL is cleartext in
/// a broker evidence or authority append.
pub trait RegistrationJournal: Send + Sync {
    fn declare(
        &self,
        declaration: &rtk_proto::ControlPayload,
    ) -> impl Future<Output = Result<()>> + Send;
    fn remove(&self, event: &AuthorityEvent) -> impl Future<Output = Result<()>> + Send;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Proposed,
    PendingChallenge,
    Verified,
    Lapsed,
    Removed,
}
#[derive(Clone)]
pub struct Registration {
    operational: rtk_types::OperationalDefaults,
    config: Config,
    declared: bool,
    verified_at: Option<Timestamp>,
    pending: Option<Challenge>,
    removed: bool,
    rotation_due: bool,
    internal_exception: Option<String>,
}
/// The layout of a stored registration, one past the shared record version since a sink names who
/// runs it. An earlier one is refused as such, and registered again.
const LAYOUT: u32 = rtk_codec::RECORD_VERSION + 1;
// PRD §4.2 / §22.8: this changed record has an explicit version. RCE defaults cannot
// migrate a signed field layout; legacy records are refused before decoding the payload.
#[derive(Serialize, Deserialize)]
#[serde(remote = "Registration")]
struct RegistrationFieldsV2 {
    operational: rtk_types::OperationalDefaults,
    config: Config,
    declared: bool,
    verified_at: Option<Timestamp>,
    pending: Option<Challenge>,
    removed: bool,
    rotation_due: bool,
    internal_exception: Option<String>,
}
#[derive(Serialize)]
struct RegistrationRef<'a>(#[serde(with = "RegistrationFieldsV2")] &'a Registration);
#[derive(Deserialize)]
struct RegistrationOwned(#[serde(with = "RegistrationFieldsV2")] Registration);
impl Serialize for Registration {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&LAYOUT)?;
        tuple.serialize_element(&RegistrationRef(self))?;
        tuple.end()
    }
}
impl<'de> Deserialize<'de> for Registration {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct RecordVisitor;
        impl<'de> serde::de::Visitor<'de> for RecordVisitor {
            type Value = Registration;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a versioned Registration")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let version: u32 = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record version"))?;
                if version != LAYOUT {
                    return Err(serde::de::Error::custom(
                        rtk_codec::UNSUPPORTED_RECORD_VERSION,
                    ));
                }
                let value: RegistrationOwned = sequence
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::custom("missing record payload"))?;
                Ok(value.0)
            }
        }
        deserializer.deserialize_tuple(2, RecordVisitor)
    }
}

/// PRD §10.2 and §25 C1: qualification must cover every window the driver can use.
/// OutboundMachine still implements the fixed C1 lifetime/redrive windows. Requested
/// shorter windows cannot reduce sink retention until that owner accepts timing inputs.
pub(crate) fn retention_horizons(
    settings: &rtk_types::OperationalDefaults,
) -> (DurationMs, DurationMs) {
    (
        settings.retry_horizon.max(defaults::RETRY_HORIZON),
        settings.redrive_window.max(defaults::REDRIVE_WINDOW),
    )
}
impl Stance {
    pub fn qualified(self, settings: &rtk_types::OperationalDefaults) -> Self {
        let (retry, redrive) = retention_horizons(settings);
        let horizon = retry.saturating_add(redrive);
        match self {
            Self::E2 {
                idempotency_window, ..
            } if idempotency_window <= horizon => Self::ShortWindow {
                offered: idempotency_window,
                horizon,
            },
            stance => stance,
        }
    }

    pub fn downgrade_reason(&self) -> Option<String> {
        let Self::ShortWindow { offered, horizon } = self else {
            return None;
        };
        Some(format!(
            "E3 at-most-once because the E2 key window ({} ms) must exceed retry and redrive ({} ms). An ambiguous delivery needs reconciliation.",
            offered.as_millis(),
            horizon.as_millis()
        ))
    }
}

impl Registration {
    pub async fn propose(
        config: Config,
        checks: RegistrationChecks,
        network: &Network,
        now: Timestamp,
    ) -> Result<Self> {
        Self::propose_with_defaults(config, checks, network, now, Default::default()).await
    }
    /// PRD §25 C1: pin the validated deployment choices to this registration's lifecycle.
    pub async fn propose_with_defaults(
        mut config: Config,
        checks: RegistrationChecks,
        network: &Network,
        now: Timestamp,
        operational: rtk_types::OperationalDefaults,
    ) -> Result<Self> {
        operational
            .validate()
            .map_err(|o| Error::new(o, "operational settings"))?;
        for check in [checks.right, checks.space_allows] {
            check.map_err(|o| Error::new(o, "registration authorization"))?;
        }
        if config.expires <= now
            || config.space_handle.is_empty()
            || config.space_handle.len() > 512
            || config.selector.len() > 2048
        {
            return Err(Error::policy("registration expired or invalid"));
        }
        if config.kind == Kind::MemberDelivery && !checks.own_device {
            return Err(Error::policy("member delivery must name own device"));
        }
        if config.kind == Kind::Ingest {
            return Err(Error::policy(
                "use ingest registration with verified sender profile",
            ));
        }
        if let Stance::E2 { lookup_url, .. } = &config.stance {
            https_with_defaults(lookup_url, &operational)?;
        }
        let (retry_horizon, redrive_window) = retention_horizons(&operational);
        config.stance = config.stance.qualified(&operational);
        if config.kind == Kind::Egress {
            checks
                .standing_approval
                .map_err(|o| Error::new(o, "standing approval"))?;
            if config.scope.required_right().is_some() {
                checks
                    .scope_right_and_approval
                    .map_err(|o| Error::new(o, "effect scope authority"))?;
            }
            if config.scope == EffectScope::Unknown
                && !matches!(
                    config.stance,
                    Stance::AtMostOnce | Stance::ShortWindow { .. }
                )
            {
                return Err(Error::policy("unknown scope is at-most-once"));
            }
        }
        if let Stance::E2 {
            lookup_url,
            idempotency_window,
        } = &config.stance
        {
            let horizon = retry_horizon.saturating_add(redrive_window);
            defaults::check_dedup_retention(
                *idempotency_window,
                horizon,
                operational.signature_freshness,
            )
            .map_err(|o| Error::new(o, "E2 retention"))?;
            network
                .validate(
                    https_with_defaults(lookup_url, &operational)?,
                    Limits::webhook_with_defaults(&operational)?,
                )
                .await?;
        }
        let checked = network
            .validate(
                https_with_defaults(&config.sink_url, &operational)?,
                Limits::webhook_with_defaults(&operational)?,
            )
            .await?;
        let internal_exception = checked.internal_exception().map(|o| o.as_str().to_owned());
        Ok(Self {
            operational,
            config,
            declared: false,
            verified_at: None,
            pending: None,
            removed: false,
            rotation_due: false,
            internal_exception,
        })
    }
    pub fn operational_defaults(&self) -> &rtk_types::OperationalDefaults {
        &self.operational
    }
    pub fn retry_policy(&self) -> rtk_delivery::RetryPolicy {
        rtk_delivery::RetryPolicy {
            base: self.operational.retry_backoff_base,
            cap: self.operational.retry_backoff_cap,
            horizon: self.operational.retry_horizon,
            max_attempts: u32::MAX,
            poison_after: u32::MAX,
        }
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn internal_exception(&self) -> Option<&str> {
        self.internal_exception.as_deref()
    }
    pub fn state(&self, now: Timestamp) -> State {
        if self.removed || now >= self.config.expires {
            State::Removed
        } else if !self.declared {
            State::Proposed
        } else if let Some(verified) = self.verified_at {
            if now >= verified
                && now < verified.saturating_add(self.operational.challenge_reverify_interval)
            {
                State::Verified
            } else {
                State::Lapsed
            }
        } else {
            State::PendingChallenge
        }
    }
    pub fn may_deliver(&self, now: Timestamp) -> Result<()> {
        match self.state(now) {
            State::Verified => Ok(()),
            State::PendingChallenge | State::Lapsed => Err(Error::new(
                Outcome::PolicyInputStale,
                "origin verification lapsed",
            )),
            _ => Err(Error::policy("registration not live")),
        }
    }
    /// Insert this destination into the member's signed `EgressDeclaration`. Who runs the sink, its
    /// scope and the registration's identity are visible in the plaintext inventory; the full URL
    /// stays in the sealed declaration/local registration, not a broker-visible effect record.
    pub fn inventory_destination(&self) -> Result<rtk_labels::inventory::Destination> {
        self.config.inventory_destination()
    }
    pub fn approval_text(&self) -> Result<String> {
        self.config.approval_text()
    }
    /// §17.3 member transport is authorized by the device's existing read
    /// access. It has no space-wide declaration. Only the broker handling
    /// that device's authenticated session may journal the binding.
    pub fn bind_member(&mut self, device: DeviceId, now: Timestamp) -> Result<()> {
        if self.config.kind != Kind::MemberDelivery
            || self.config.device != device
            || self.state(now) != State::Proposed
        {
            return Err(Error::policy("member delivery binding"));
        }
        self.declared = true;
        Ok(())
    }

    /// A ping goes out from the broker, which journals the registration itself; the registrant's
    /// endpoint publishes its sealed declaration.
    pub fn bind_ping(&mut self, device: DeviceId, now: Timestamp) -> Result<()> {
        if self.config.kind != Kind::Ping
            || self.config.device != device
            || self.state(now) != State::Proposed
        {
            return Err(Error::policy("ping binding"));
        }
        self.declared = true;
        Ok(())
    }

    pub async fn publish(
        &mut self,
        journal: &impl RegistrationJournal,
        now: Timestamp,
    ) -> Result<rtk_proto::ControlPayload> {
        if self.state(now) != State::Proposed {
            return Err(Error::policy("registration publication state"));
        }
        let declaration = crate::records::control(
            "webhook-declared",
            &crate::records::Declared {
                registration: self.config.clone(),
                approval_text: self.approval_text()?,
                internal_exception: self.internal_exception.clone(),
            },
        )?;
        journal.declare(&declaration).await?;
        self.declared = true;
        Ok(declaration)
    }
    /// The owner publishes this nonce at the origin. A stale token can
    /// never satisfy verification, even while its registration remains live.
    pub fn pending_challenge(&self, now: Timestamp) -> Option<&Challenge> {
        self.pending.as_ref().filter(|challenge| {
            let issued = challenge.signed.statement.issued;
            now >= issued
                && now.saturating_since(issued) < self.operational.challenge_reverify_lead
                && self.state(now) != State::Removed
        })
    }
    pub fn challenge_due(&self, now: Timestamp) -> bool {
        self.state(now) != State::Removed
            && self.declared
            && (self.rotation_due
                || self.verified_at.is_none_or(|v| {
                    now >= v.saturating_add(
                        self.operational
                            .challenge_reverify_interval
                            .saturating_sub(self.operational.challenge_reverify_lead),
                    )
                }))
    }
    /// A new key is waiting for the origin to prove itself again.
    pub fn rotation_pending(&self) -> bool {
        self.rotation_due
    }
    pub fn signing_key_rotated(&mut self) {
        self.rotation_due = true;
        self.pending = None;
    }
    /// Returns a signed, nonce-bound token for the origin administrator to serve. An echo at a
    /// caller-controlled path cannot satisfy this challenge; GET never sends the token. It names the
    /// Ed25519 key that signs deliveries from now on, so an origin that serves the token after a
    /// rotation was given the new key with it (PRD §17.3 "Key rotation"). A shared secret is not named:
    /// anybody can read the token.
    pub fn challenge(
        &mut self,
        signer: &SigningKey,
        signing_key: Option<[u8; 32]>,
        rng: &mut dyn Rng,
        now: Timestamp,
    ) -> Result<&Challenge> {
        if !self.declared || self.state(now) == State::Removed {
            return Err(Error::policy("registration not challengeable"));
        }
        let mut nonce = [0; 32];
        rng.fill_bytes(&mut nonce);
        let origin = https(&self.config.sink_url)?.origin().as_str().to_owned();
        let statement = ChallengeStatement {
            registration: self.config.id,
            registrant: self.config.registrant,
            space_handle: self.config.space_handle.clone(),
            origin,
            issued: now,
            nonce,
            broker: self.config.kind != Kind::Egress,
            signing_key,
        };
        let signed =
            Signed::sign(statement, signer).map_err(|_| Error::policy("challenge signer class"))?;
        let token = data_encoding::BASE64URL_NOPAD.encode(
            &rtk_codec::to_vec(&signed).map_err(|_| Error::malformed("challenge encoding"))?,
        );
        self.pending = Some(Challenge { signed, token });
        self.pending
            .as_ref()
            .ok_or_else(|| Error::malformed("challenge state"))
    }
    pub async fn verify_challenge(
        &mut self,
        network: &Network,
        workers: &crate::workers::Workers,
        clock: &dyn rtk_env::Clock,
    ) -> Result<()> {
        let now = clock.now();
        if self.state(now) == State::Removed {
            return Err(Error::policy("removed registration"));
        }
        let challenge = self
            .pending
            .as_ref()
            .ok_or_else(|| Error::policy("no pending challenge"))?;
        if now < challenge.signed.statement.issued
            || now.saturating_since(challenge.signed.statement.issued)
                >= self.operational.challenge_reverify_lead
        {
            return Err(Error::signature("challenge expired"));
        }
        let destination = https_with_defaults(&challenge.url(), &self.operational)?;
        let permit = workers.acquire_sink(&self.config, now)?;
        let response = network
            .send(
                HttpRequest::new(http::Method::GET, destination, Zeroizing::new(Vec::new())),
                Limits::webhook_with_defaults(&self.operational)?,
                SendProgress::default(),
            )
            .await;
        let now = clock.now();
        // A missing challenge file says nothing about the health of other
        // registrations that share this origin.
        if !response.as_ref().is_ok_and(|r| r.status.is_client_error())
            && let Some(healthy) = crate::workers::sink_health(&response)
        {
            permit.complete(healthy, now);
        }
        let response = response?;
        if !response.status.is_success() || response.body.as_slice() != challenge.token.as_bytes() {
            return Err(Error::signature("origin challenge failed"));
        }
        if now < challenge.signed.statement.issued
            || now.saturating_since(challenge.signed.statement.issued)
                >= self.operational.challenge_reverify_lead
            || now >= self.config.expires
        {
            return Err(Error::signature("challenge expired"));
        }
        self.verified_at = Some(now);
        self.pending = None;
        self.rotation_due = false;
        Ok(())
    }
    pub async fn remove(&mut self, journal: &impl RegistrationJournal) -> Result<()> {
        let event = AuthorityEvent::RegistrationRemoved {
            space: self.config.space,
            registration: self.config.id,
            kind: rtk_proto::RegistrationKind::Webhook,
        };
        journal.remove(&event).await?;
        self.removed = true;
        self.pending = None;
        Ok(())
    }
    /// Apply an authenticated authority-feed removal/revocation, including after restore.
    pub fn apply_authority(&mut self, event: &AuthorityEvent) {
        let revoke = removes_registration(
            event,
            self.config.id,
            self.config.space,
            self.config.registrant,
            self.config.device,
        );
        if revoke {
            self.removed = true;
            self.pending = None;
        }
    }
}
pub(crate) fn removes_registration(
    event: &AuthorityEvent,
    id: RegistrationId,
    space: SpaceId,
    registrant: PrincipalId,
    device_id: DeviceId,
) -> bool {
    match event {
        AuthorityEvent::RegistrationRemoved {
            registration,
            space: removed_space,
            kind,
        } => {
            *registration == id
                && *removed_space == space
                && *kind == rtk_proto::RegistrationKind::Webhook
        }
        AuthorityEvent::DeviceRemoval { principal, device } => {
            *principal == registrant && *device == device_id
        }
        AuthorityEvent::Revocation { target, .. } => match target {
            rtk_proto::RevocationTarget::Principal(p) => *p == registrant,
            rtk_proto::RevocationTarget::Device { principal, device } => {
                *principal == registrant && *device == device_id
            }
            _ => false,
        },
        _ => false,
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Challenge {
    pub signed: Signed<ChallengeStatement>,
    token: String,
}
impl Challenge {
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn url(&self) -> String {
        format!(
            "{}/.well-known/ratatoskr-sink/{}",
            self.signed.statement.origin, self.signed.statement.registration
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct ChallengeStatement {
    pub registration: RegistrationId,
    pub registrant: PrincipalId,
    pub space_handle: String,
    pub origin: String,
    pub issued: Timestamp,
    pub nonce: [u8; 32],
    pub broker: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key: Option<[u8; 32]>,
}
impl Statement for ChallengeStatement {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            if self.broker {
                "ratatoskr.webhook.challenge.broker"
            } else {
                "ratatoskr.webhook.challenge.endpoint"
            },
            if self.broker {
                KeyClass::Broker
            } else {
                KeyClass::Device
            },
        )
    }
}
pub(crate) fn https(url: &str) -> Result<Destination> {
    https_with_defaults(url, &Default::default())
}
pub(crate) fn https_with_defaults(
    url: &str,
    settings: &rtk_types::OperationalDefaults,
) -> Result<Destination> {
    // PC-54. Only plain route segments belong here. Reject query strings and
    // encoded segments before normalization, including on the approval surface.
    if url.contains(['?', '%', '='])
        || url.split('/').skip(3).any(|segment| {
            matches!(
                segment.to_ascii_lowercase().as_str(),
                "token"
                    | "secret"
                    | "credential"
                    | "password"
                    | "key"
                    | "api-key"
                    | "api_key"
                    | "access_token"
                    | "bearer"
                    | "authorization"
            )
        })
    {
        return Err(Error::policy("credentials are not allowed in webhook URLs"));
    }
    let d = Destination::parse_with_defaults(url, settings)?;
    if d.protocol() != Protocol::Https {
        return Err(Error::policy("HTTPS required"));
    }
    Ok(d)
}
/// Admission quota remains bounded even while registrations wait for a challenge.
pub struct Registry {
    entries: BTreeMap<RegistrationId, Registration>,
    total: usize,
    per_registrant: usize,
}
impl Registry {
    pub fn new(total: usize, per_registrant: usize) -> Result<Self> {
        if total == 0 || per_registrant == 0 {
            return Err(Error::malformed("registration quota"));
        }
        Ok(Self {
            entries: BTreeMap::new(),
            total,
            per_registrant,
        })
    }
    pub fn insert(&mut self, registration: Registration, now: Timestamp) -> Result<()> {
        self.entries
            .retain(|_, entry| entry.state(now) != State::Removed);
        if registration.state(now) == State::Removed {
            return Err(Error::policy("registration not live"));
        }
        let config = registration.config();
        if self.entries.contains_key(&config.id) {
            return Err(Error::policy("registration id reused"));
        }
        if self.entries.len() >= self.total
            || self
                .entries
                .values()
                .filter(|r| r.config.registrant == config.registrant)
                .count()
                >= self.per_registrant
        {
            return Err(Error::overloaded("registration quota"));
        }
        self.entries.insert(config.id, registration);
        Ok(())
    }
    pub fn get_mut(&mut self, id: RegistrationId) -> Option<&mut Registration> {
        self.entries.get_mut(&id)
    }
    pub fn apply_authority(&mut self, event: &AuthorityEvent) {
        for registration in self.entries.values_mut() {
            registration.apply_authority(event);
        }
    }
}
