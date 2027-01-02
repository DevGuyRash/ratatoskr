//! The bridge role (PRD §17.5, §17.6): the daemon assembly enrolled as a service whose device
//! keys a named operator holds, serving one platform's mirror and relay-sealed attachments.
//!
//! A bridge is a member endpoint in its own process, so it needs everything a daemon has: an
//! endpoint, a broker session, and a custodian for its platform credential. What the role adds
//! is one bounded task. Each round it answers admission handoffs for the spaces its operator
//! names, adopts announced attachments, mirrors each attachment outbound, takes inbound events
//! from the platform and answers its members. The platform credential is a custodian handle;
//! every call is a bound use authorized from the credential's creator policy, so the bridge
//! never holds the token. A fault in one step is logged and never stops another attachment, the
//! next round or the daemon.
use crate::{
    Error, Result,
    bridge_callback::{Callback, Secrets, Taking, Transport, refused},
    notify_worker::{SecretUse, profile},
    ops::DispatchContext,
    process::BridgePlatform,
};
use rtk_bridges::{
    bridge::{Bridge, Provision},
    callback::{Check, Inbox, SignatureSecret},
    ingest::Verifier,
    registration::Local,
    service::Service,
    store::BridgeStore,
    transport::{AuthenticatedFiles, CustodianInbound, CustodianPlatform, Gate},
};
use rtk_env::Clock;
use rtk_env::log::{Step, note};
use rtk_types::{DurationMs, HasOutcome, Outcome, SecretHandleId, SpaceId};
use rtk_webhooks::{
    ingest::{IngestConfig, IngestRegistration, Placement, VerifiedProfile},
    signing::TrustedKey,
    workers::{WorkerLimits, Workers},
};
use serde::Deserialize;
use std::{path::Path, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// How often a round runs. A bridge answers an invitation or a post within this long.
const TICK: Duration = Duration::from_secs(5);
/// How often the bridge reads again what the log says of a few members of its spaces.
const LOOKUPS: Duration = Duration::from_secs(10);
/// The configured name of the app-level token that opens Slack's socket. Slack refuses it for
/// posting and for files, and refuses the bot token, which does both, for the socket.
const SLACK_SOCKET: &str = "slack-socket";

/// The operator's provisioning of this bridge. It holds handles and names, never a credential.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeConfig {
    /// Who holds this bridge's device keys: the party every member is told operates it.
    pub operator: String,
    /// The spaces this operator serves. A bridge that is not yet a member can see nothing of a
    /// space, so the operator names the ones whose invitations it answers, and who made each.
    pub spaces: Vec<rtk_bridges::service::Served>,
    /// The platform workspace, repository or mailbox account the bridge serves. Voice: the ID of the
    /// provider's Call Control application, which serves this bridge alone.
    pub workspace: String,
    /// What people call that workspace, shown beside its ID to every member of a bridged space.
    #[serde(default)]
    pub workspace_name: Option<String>,
    /// The conversation on the platform that attachments of this bridge mirror. Voice: the number
    /// of the telephone that may join, as `+15550100`.
    pub target: String,
    /// The custodian handle of the platform credential. A bridge that has none yet runs, so that
    /// its operator can create one through its local API, and takes the handle the operator then
    /// configures under the platform's name in the daemon configuration's `credentials`.
    #[serde(default)]
    pub credential: Option<SecretHandleId>,
    /// GitHub only: the operator attests the repository is private.
    #[serde(default)]
    pub private_repository: bool,
    /// Where GitHub, an SMS provider or the Bot Framework calls this bridge. The other platforms
    /// are read over a connection the bridge opens, and take no such section. Slack and Discord
    /// take one where the network lets the bridge open none (PRD §25 E4).
    #[serde(default)]
    pub inbound: Option<InboundConfig>,
    /// On an ordinary Linux install: the state directory of the daemon that starts this account's
    /// agents. The credential is used only while that daemon keeps all of them confined (§17.5).
    #[serde(default)]
    pub agents_of: Option<std::path::PathBuf>,
}
/// The bridge's own HTTPS endpoint for a platform's deliveries (PRD §17.3 I-1), and what
/// authenticates them. Nothing here is secret.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundConfig {
    pub listener: crate::inbound_https::ListenerConfig,
    /// The exact URL configured at the platform, on a domain the operator controls and not one of
    /// the broker's host, reached through a tunnel that does not end TLS.
    pub url: String,
    /// GitHub: the custodian handle of the webhook's secret, a credential of its own. Slack: that of
    /// the app's signing secret.
    #[serde(default)]
    pub signing_secret: Option<SecretHandleId>,
    /// Telnyx: the account's public key, in base64 as its portal shows it. A Twilio account needs
    /// none: its auth token, which is the bridge's credential, signs its requests. Discord: the
    /// application's public key, in hex as its portal shows it.
    #[serde(default)]
    pub public_key: Option<String>,
    /// Teams: the bot's app ID, the audience of the Bot Framework's tokens.
    #[serde(default)]
    pub app_id: Option<String>,
    /// Teams: where the Bot Framework publishes its signing keys, when that is not
    /// `https://login.botframework.com`.
    #[serde(default)]
    pub connector_keys: Option<ConnectorKeys>,
}
/// A Bot Framework key service reached at an origin, and under a CA, the operator names.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorKeys {
    pub origin: String,
    /// A PEM CA certificate, for a service whose certificate no public CA issued.
    #[serde(default)]
    pub ca: Option<std::path::PathBuf>,
    /// The addresses of a service inside the operator's own network.
    #[serde(default)]
    pub addresses: Vec<std::net::IpAddr>,
}
impl InboundConfig {
    pub(crate) fn destination(&self) -> Result<rtk_net::Destination> {
        let url = rtk_net::Destination::parse(&self.url)
            .map_err(|_| Error::malformed("bridge callback URL"))?;
        if url.protocol() != rtk_net::Protocol::Https {
            return Err(Error::malformed("bridge callback URL"));
        }
        Ok(url)
    }
    /// The path of [`Self::url`], the only one served.
    pub(crate) fn path(&self) -> Result<String> {
        let url = url::Url::parse(self.destination()?.url())
            .map_err(|_| Error::malformed("bridge callback URL"))?;
        // A route pattern is not a path.
        if url.path().contains(['{', '}', '*', ':']) {
            return Err(Error::malformed("bridge callback path"));
        }
        Ok(url.path().to_owned())
    }
}
impl BridgeConfig {
    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&std::fs::read_to_string(path)?)
    }
    /// Validate the configuration's text itself, for a caller that already read it.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > 64 * 1024 {
            return Err(Error::malformed("bridge configuration size"));
        }
        let config: Self =
            toml::from_str(text).map_err(|_| Error::malformed("bridge configuration"))?;
        config.operator_party()?;
        let named = |name: &String| {
            (1..=128).contains(&name.trim().len()) && !name.chars().any(char::is_control)
        };
        if config.spaces.len() > 64
            || config.workspace.is_empty()
            || config.target.is_empty()
            || !config.workspace_name.as_ref().is_none_or(named)
        {
            return Err(Error::malformed("bridge configuration"));
        }
        Ok(config)
    }
    pub fn operator_party(&self) -> Result<rtk_types::OperatingParty> {
        self.operator
            .parse()
            .map_err(|_| Error::malformed("bridge operator"))
    }
}

/// A bridge process: which platform it serves, and how it was provisioned.
#[derive(Clone, Debug)]
pub struct Role {
    pub platform: BridgePlatform,
    pub config: BridgeConfig,
}
impl Role {
    pub fn enroll_as(&self) -> Result<crate::endpoint::EnrollAs> {
        Ok(crate::endpoint::EnrollAs::Bridge(
            self.config.operator_party()?,
        ))
    }
    /// The credential's handle: the provisioned one, or the one configured since.
    pub(crate) fn credential(&self, context: &DispatchContext) -> Result<SecretHandleId> {
        if let Some(handle) = self.config.credential {
            return Ok(handle);
        }
        Self::configured(context, self.platform.as_str())?
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "bridge credential handle"))
    }
    /// The handle the operator configured under `name`.
    fn configured(context: &DispatchContext, name: &str) -> Result<Option<SecretHandleId>> {
        let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
        Ok(config.credentials().get(name).copied())
    }
    /// What the bridge cannot do because a credential was not configured, for its operator.
    fn lacks(&self, context: &DispatchContext) -> Result<Option<Missing>> {
        let name = self.platform.as_str();
        if self.config.credential.is_none() && Self::configured(context, name)?.is_none() {
            return Ok(Some(Missing::Platform));
        }
        if self.platform == BridgePlatform::Slack
            && self.config.inbound.is_none()
            && Self::configured(context, SLACK_SOCKET)?.is_none()
        {
            return Ok(Some(Missing::Socket));
        }
        Ok(None)
    }
    /// The platform this process serves, or the exact refusal for one this build cannot or that its
    /// provisioning does not suffice for.
    pub fn platform(&self) -> Result<rtk_bridges::Platform> {
        let platform = self.served()?;
        let called = matches!(
            platform,
            rtk_bridges::Platform::Github
                | rtk_bridges::Platform::Sms
                | rtk_bridges::Platform::Teams
                | rtk_bridges::Platform::Voice
        );
        match &self.config.inbound {
            None if called => {
                return Err(Error::malformed(
                    "this platform calls the bridge: its provisioning needs an [inbound] section",
                ));
            }
            Some(_)
                if !called
                    && !matches!(
                        platform,
                        rtk_bridges::Platform::Slack | rtk_bridges::Platform::Discord
                    ) =>
            {
                return Err(Error::malformed(
                    "this platform is read over a connection the bridge opens: no [inbound] section",
                ));
            }
            None => {}
            Some(inbound) => {
                inbound.path()?;
                let missing = match platform {
                    rtk_bridges::Platform::Github | rtk_bridges::Platform::Slack => {
                        inbound.signing_secret.is_none()
                    }
                    rtk_bridges::Platform::Teams => inbound.app_id.is_none(),
                    rtk_bridges::Platform::Discord => inbound.public_key.is_none(),
                    rtk_bridges::Platform::Voice => {
                        inbound.public_key.is_none()
                            && !(self.config.workspace.starts_with("AC")
                                && self.config.workspace.len() == 34
                                && self.config.workspace[2..]
                                    .bytes()
                                    .all(|b| b.is_ascii_hexdigit()))
                    }
                    _ => false,
                };
                if missing {
                    return Err(Error::malformed(
                        "bridge callback authentication (signing_secret, app_id or public_key)",
                    ));
                }
            }
        }
        if platform == rtk_bridges::Platform::Voice && self.config.spaces.len() > 1 {
            return Err(Error::malformed(
                "a telephone takes part in the calls of one space: name one in `spaces`",
            ));
        }
        Ok(platform)
    }
    fn served(&self) -> Result<rtk_bridges::Platform> {
        Ok(match self.platform {
            BridgePlatform::Email => rtk_bridges::Platform::Email,
            BridgePlatform::Slack => rtk_bridges::Platform::Slack,
            BridgePlatform::Github => rtk_bridges::Platform::Github,
            BridgePlatform::Discord => rtk_bridges::Platform::Discord,
            BridgePlatform::Sms => rtk_bridges::Platform::Sms,
            BridgePlatform::Teams => rtk_bridges::Platform::Teams,
            BridgePlatform::Matrix => rtk_bridges::Platform::Matrix,
            BridgePlatform::Telegram => rtk_bridges::Platform::Telegram,
            BridgePlatform::Voice if cfg!(all(unix, feature = "voice")) => {
                rtk_bridges::Platform::Voice
            }
            BridgePlatform::Voice => {
                return Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "the voice bridge is not built into this daemon",
                ));
            }
        })
    }
}

pub struct BridgeServiceWorker {
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
impl BridgeServiceWorker {
    /// Start serving `role` through `gate`, the custodian that holds the platform credential.
    /// A platform this build cannot serve is refused here, before anything starts.
    pub fn start<G: Gate + 'static>(
        context: Arc<DispatchContext>,
        gate: G,
        role: Role,
    ) -> Result<Self> {
        role.platform()?;
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(context, Arc::new(gate), role, stop.clone()));
        Ok(Self { stop, task })
    }
    pub async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

/// What the operator has to put right, said when it changes and not in every round.
#[derive(Clone, PartialEq)]
enum Missing {
    /// The remote custodian's operator did not name this bridge there.
    Custodian,
    Platform,
    Socket,
    Unusable(Outcome),
    /// Ports of the platform that the custodian's operator has not opened.
    Ports(Vec<(rtk_net::Protocol, u16)>),
}

#[derive(Default)]
struct Lack(Option<Missing>);
impl Lack {
    fn is(&mut self, lack: Option<Missing>) {
        if self.0 == lack {
            return;
        }
        match &lack {
            Some(Missing::Custodian) => note!(
                Warn,
                Step::Bridge,
                "the bridge serves nothing until `rtkd remote-custodian bridge` names it on its custodian's machine"
            ),
            Some(Missing::Platform) => note!(
                Warn,
                Step::Bridge,
                "the bridge cannot send or receive without its platform credential"
            ),
            Some(Missing::Socket) => note!(
                Warn,
                Step::Bridge,
                "the bridge posts but cannot receive because `[credentials]` has no `slack-socket`"
            ),
            Some(Missing::Unusable(outcome)) => note!(
                Warn,
                Step::Bridge,
                "the bridge posts but cannot receive because the credential it reads with cannot be used",
                outcome
            ),
            Some(Missing::Ports(ports)) => {
                for (protocol, port) in ports {
                    rtk_custodian::note_closed_port(Step::Bridge, *protocol, *port);
                }
            }
            None => note!(Info, Step::Bridge, "bridge credentials available again"),
        }
        self.0 = lack;
    }
}

/// Pool and circuit breaker settings used by the bridge role (§15.3).
pub fn worker_limits(platform: rtk_bridges::Platform) -> WorkerLimits {
    WorkerLimits {
        total: 16,
        // A telephone call is spoken to, and ended, while another caller is turned away.
        per_sink: if platform == rtk_bridges::Platform::Voice {
            4
        } else {
            1
        },
        per_registrant: 4,
        max_sinks: 256,
        requests_per_minute: 60,
        breaker_failures: 3,
        breaker_cooldown: DurationMs::from_mins(1),
    }
}

async fn run<G: Gate + 'static>(
    context: Arc<DispatchContext>,
    gate: Arc<G>,
    role: Role,
    stop: CancellationToken,
) {
    let uses = Arc::new(SecretUse::new(context.clone(), gate));
    let platform = match role.platform() {
        Ok(platform) => platform,
        Err(error) => {
            note!(
                Error,
                Step::Bridge,
                "bridge provisioning",
                outcome = error.outcome()
            );
            return;
        }
    };
    let workers = match Workers::new(worker_limits(platform)) {
        Ok(workers) => workers,
        Err(error) => {
            note!(
                Error,
                Step::Bridge,
                "bridge worker limits",
                outcome = error.outcome()
            );
            return;
        }
    };
    #[cfg(all(unix, feature = "voice"))]
    if platform == rtk_bridges::Platform::Voice {
        return crate::phone::run(context, uses, workers, role, stop).await;
    }
    let _lookups = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(keep_lookups(
        context.clone(),
        role.config.spaces.iter().map(|space| space.id).collect(),
    )));
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut callback: Option<Callback<G>> = None;
    let mut lack = Lack::default();
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = ticker.tick() => {}
        }
        if let Some(inbound) = &role.config.inbound {
            if callback.as_ref().is_none_or(|callback| !callback.running()) {
                match Callback::start(inbound, platform).await {
                    Ok(listening) => callback = Some(listening),
                    Err(error) => {
                        note!(
                            Error,
                            Step::Bridge,
                            "bridge callback listener",
                            outcome = error.outcome()
                        );
                    }
                }
            } else if let Some(Err(error)) = callback.as_ref().map(Callback::renew) {
                note!(
                    Warn,
                    Step::Bridge,
                    "bridge callback certificate not reloaded",
                    outcome = error.outcome()
                );
            }
        }
        if let Err(error) = round(
            &context,
            &uses,
            &workers,
            &role,
            callback.as_ref(),
            &mut lack,
        )
        .await
        {
            // No endpoint, broker or credential yet is the normal state of a starting bridge.
            note!(
                Debug,
                Step::Bridge,
                "bridge round skipped",
                outcome = error.outcome()
            );
        }
        if let Err(error) = uses.tell_rejections(false).await {
            note!(
                Debug,
                Step::Bridge,
                "rejected signatures not yet on record",
                outcome = error.outcome()
            );
        }
    }
    if let Some(callback) = callback {
        callback.shutdown().await;
    }
    if let Err(error) = uses.tell_rejections(true).await {
        note!(
            Warn,
            Step::Bridge,
            "rejected signatures stay on the custodian's record alone",
            outcome = error.outcome()
        );
    }
}

/// Keep what the log says of the members of `spaces` fresh, so that somebody on the platform can ask
/// for one of them by name (PRD §17.6 "Start talking"). It goes on beside the rounds, so that a slow
/// log holds up no post.
async fn keep_lookups(context: Arc<DispatchContext>, spaces: Vec<rtk_types::SpaceId>) {
    let mut ticker = tokio::time::interval(LOOKUPS);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let Ok(runtime) = context.endpoint() else {
            continue;
        };
        let Ok(kt) = runtime.kt_reader().await else {
            continue;
        };
        if let Err(error) = runtime
            .endpoint()
            .keep_member_lookups_with(&kt, &spaces, Some(runtime.state_directory()))
            .await
        {
            note!(
                Debug,
                Step::Bridge,
                "members' names not read again",
                outcome = error.outcome()
            );
        }
    }
}

/// The host could obtain a certificate for a name of its own, and so read what the platform sends
/// (PRD §17.3 I-1).
pub(crate) async fn outside_broker(
    runtime: &crate::endpoint::EndpointRuntime,
    inbound: &InboundConfig,
) -> Result<()> {
    let broker = runtime.broker_origin().await?;
    let host = inbound.destination()?;
    if rtk_net::Destination::parse(&broker).is_ok_and(|broker| broker.shares_domain(&host)) {
        return Err(Error::denied(
            "a bridge callback in the broker's own domain",
        ));
    }
    Ok(())
}
/// The bridge's own connection to its platform, as an ingest registration that judges what the
/// platform sends under `profile` with `key`.
pub(crate) fn registration(
    runtime: &crate::endpoint::EndpointRuntime,
    bounds: &rtk_types::SecurityBounds,
    role: &Role,
    inbound: &InboundConfig,
    profile: rtk_webhooks::Result<VerifiedProfile>,
    key: TrustedKey,
) -> Result<IngestRegistration> {
    IngestRegistration::new(
        IngestConfig {
            // Attachments, not registrations of a space, say where an event goes.
            id: rtk_types::RegistrationId::from_bytes([0; 16]),
            registrant: runtime.principal(),
            device: runtime.endpoint().device(),
            space: role
                .config
                .spaces
                .first()
                .map_or(SpaceId::from_bytes([0; 16]), |space| space.id),
            capability: rtk_proto::CapabilityRef(Vec::new()),
            origin: inbound.destination()?.origin().as_str().to_owned(),
        },
        profile.map_err(refused)?,
        Placement::Member {
            member_controlled_domain: true,
            tls_passthrough: true,
            host_holds_secret: false,
        },
        false,
        Ok(()),
        bounds.dedup_retention(),
        vec![key],
    )
    .map_err(refused)
}
/// Telnyx's public key, in base64 as its portal shows it.
pub(crate) fn telnyx_key(text: &str) -> Result<[u8; 32]> {
    data_encoding::BASE64
        .decode(text.as_bytes())
        .ok()
        .and_then(|key| key.try_into().ok())
        .ok_or_else(|| Error::malformed("Telnyx public key"))
}

/// What judges the platform's deliveries for `bridge`, from the operator's provisioning.
async fn receiver<G: Gate + 'static>(
    context: &DispatchContext,
    runtime: &crate::endpoint::EndpointRuntime,
    uses: &Arc<SecretUse<G>>,
    bridge: Arc<Bridge<Arc<Transport<G>>>>,
    read: Arc<Transport<G>>,
    role: &Role,
) -> Result<Taking<G>> {
    let platform = role.platform()?;
    let inbound = role
        .config
        .inbound
        .as_ref()
        .ok_or_else(|| Error::malformed("bridge inbound provisioning"))?;
    outside_broker(runtime, inbound).await?;
    let verifying = async |handle| through(context, uses, handle, "verify").await;
    let pool = Arc::new(
        rtk_crypto::ComputePool::new(
            1.try_into()
                .map_err(|_| Error::malformed("bridge callback worker"))?,
            32.try_into()
                .map_err(|_| Error::malformed("bridge callback queue"))?,
        )
        .map_err(refused)?,
    );
    let source = format!("{}/{}", platform.name(), role.config.workspace);
    let bounds = runtime
        .endpoint()
        .security_bounds()
        .await
        .map_err(crate::ops::domain)?;
    let registration = |profile: rtk_webhooks::Result<VerifiedProfile>, key: TrustedKey| {
        registration(runtime, &bounds, role, inbound, profile, key).map(Box::new)
    };
    let mut mac = Secrets::None(rtk_webhooks::signing::NoMac);
    let check = match platform {
        rtk_bridges::Platform::Github => {
            let secret = inbound
                .signing_secret
                .ok_or_else(|| Error::malformed("GitHub webhook secret handle"))?;
            mac = Secrets::Platform(SignatureSecret(verifying(secret).await?));
            Check::Signed(Verifier::Github {
                registration: registration(
                    VerifiedProfile::github(source),
                    TrustedKey::CompatHmac(secret),
                )?,
            })
        }
        rtk_bridges::Platform::Slack => {
            // Both would bring every event, and HTTP is for whoever cannot use the other.
            if Role::configured(context, SLACK_SOCKET)?.is_some() {
                return Err(Error::denied(
                    "Slack's HTTP mode beside its Socket Mode: remove [inbound] or `slack-socket`",
                ));
            }
            let signing_secret = inbound
                .signing_secret
                .ok_or_else(|| Error::malformed("Slack signing secret handle"))?;
            mac = Secrets::Platform(SignatureSecret(verifying(signing_secret).await?));
            Check::Signed(Verifier::Slack { signing_secret })
        }
        rtk_bridges::Platform::Discord => Check::Signed(Verifier::Discord {
            key: inbound
                .public_key
                .as_deref()
                .and_then(|key| {
                    data_encoding::HEXLOWER_PERMISSIVE
                        .decode(key.as_bytes())
                        .ok()
                })
                .and_then(|key| key.try_into().ok())
                .ok_or_else(|| Error::malformed("Discord public key"))?,
        }),
        rtk_bridges::Platform::Sms => match &inbound.public_key {
            Some(key) => Check::Signed(Verifier::Telnyx {
                registration: registration(
                    VerifiedProfile::telnyx(source),
                    TrustedKey::Ed25519(
                        rtk_webhooks::Ed25519VerifyingKey::from_bytes(&telnyx_key(key)?)
                            .map_err(refused)?,
                    ),
                )?,
            }),
            None => {
                let credential = role.credential(context)?;
                Check::Twilio {
                    verify: verifying(credential).await?,
                    read,
                    credential,
                    url: inbound.url.clone(),
                }
            }
        },
        rtk_bridges::Platform::Teams => {
            let app = inbound
                .app_id
                .clone()
                .ok_or_else(|| Error::malformed("Teams app ID"))?;
            let clock: Arc<dyn Clock> = Arc::new(rtk_env::SystemClock);
            let (origin, network) = match &inbound.connector_keys {
                None => (
                    "https://login.botframework.com".to_owned(),
                    rtk_net::Network::https(&[], &[], &[], clock.clone()),
                ),
                Some(keys) => {
                    let ca = match &keys.ca {
                        Some(path) => {
                            use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};
                            vec![
                                CertificateDer::from_pem_file(path)
                                    .map_err(|_| Error::malformed("connector key service CA"))?
                                    .to_vec(),
                            ]
                        }
                        None => Vec::new(),
                    };
                    let internal = if keys.addresses.is_empty() {
                        Vec::new()
                    } else {
                        vec![(keys.origin.clone(), keys.addresses.clone())]
                    };
                    (
                        keys.origin.clone(),
                        rtk_net::Network::https(
                            std::slice::from_ref(&keys.origin),
                            &ca,
                            &internal,
                            clock.clone(),
                        ),
                    )
                }
            };
            Check::Signed(Verifier::Teams(
                rtk_bridges::ingest::TeamsKeys::discover(
                    app,
                    network.map_err(refused)?,
                    rtk_net::Origin::parse(&origin).map_err(refused)?,
                    clock.now(),
                    &pool,
                )
                .await
                .map_err(refused)?,
            ))
        }
        _ => return Err(Error::malformed("bridge callback platform")),
    };
    Ok(Taking {
        bridge,
        check,
        mac,
        pool,
    })
}

/// The store every attachment of this bridge lives in, one per state directory.
pub(crate) fn store(context: &DispatchContext) -> Result<BridgeStore> {
    static STORES: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeMap<std::path::PathBuf, BridgeStore>>,
    > = std::sync::OnceLock::new();
    let directory = context.state_dir.join("bridge-role");
    let mut stores = STORES
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| Error::refused(Outcome::Failed, "bridge stores"))?;
    if let Some(store) = stores.get(&directory) {
        return Ok(store.clone());
    }
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    let pool = Arc::new(
        rtk_crypto::ComputePool::new(
            1.try_into()
                .map_err(|_| Error::malformed("bridge worker"))?,
            16.try_into()
                .map_err(|_| Error::malformed("bridge queue"))?,
        )
        .map_err(|error| Error::refused(error.outcome(), "bridge pool"))?,
    );
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(directory.join("bridge.db"))
            .map_err(|error| Error::refused(error.outcome(), "bridge store"))?,
        pool,
    );
    stores.insert(directory, store.clone());
    Ok(store)
}

/// The platform as the credential `handle` reaches it for `use_name`.
pub(crate) async fn through<G: Gate + 'static>(
    context: &DispatchContext,
    uses: &Arc<SecretUse<G>>,
    handle: SecretHandleId,
    use_name: &str,
) -> Result<Transport<G>> {
    let (profile, origin) = profile(&crate::bound_use::usable(context, handle).await?, use_name)?;
    Ok(CustodianPlatform::with_gate(
        uses.gate.clone(),
        origin,
        profile,
        uses.clone(),
    ))
}

/// The bridge as the endpoint, the broker session and the credential's record make it now.
pub(crate) async fn assemble<G: Gate + 'static>(
    context: &Arc<DispatchContext>,
    uses: &Arc<SecretUse<G>>,
    workers: &Workers,
    role: &Role,
) -> Result<Assembled<G>> {
    let platform = role.platform()?;
    let runtime = context.endpoint()?;
    if let Some(custodian) = &context.custodian {
        custodian.require_bridge(runtime.principal()).await?;
    }
    let client = runtime.sequencer().await?;
    let handle = role.credential(context)?;
    let transport = Arc::new(through(context, uses, handle, "send").await?);
    let store = store(context)?;
    // Twilio takes no files: it fetches them, from the endpoint it calls (PRD §17.6).
    let media = match &role.config.inbound {
        Some(inbound) if platform == rtk_bridges::Platform::Sms && inbound.public_key.is_none() => {
            Some(crate::bridge_callback::media_base(inbound)?)
        }
        _ => None,
    };
    let bridge = Arc::new(
        Bridge::new(
            runtime.endpoint().clone(),
            client,
            store.clone(),
            runtime.own_space().await?.0,
            Provision {
                platform,
                local: Local {
                    credential: handle,
                    namespace: role.config.workspace.clone(),
                    target: role.config.target.clone(),
                },
                private_repository: role.config.private_repository,
            },
            transport.clone(),
            workers.clone(),
            Arc::new(rtk_env::SystemClock),
            runtime.bridge_signer()?,
            crate::ops::notify::milestones()?,
        )
        .with_pair_sessions(runtime.successors.clone())
        .with_kt(runtime.kt_reader().await.ok())
        .with_media(media)
        .with_workspace_name(role.config.workspace_name.clone()),
    );
    Ok(Assembled {
        runtime,
        bridge,
        transport,
        store,
    })
}
pub(crate) struct Assembled<G> {
    pub(crate) runtime: Arc<crate::endpoint::EndpointRuntime>,
    pub(crate) bridge: Arc<Bridge<Arc<Transport<G>>>>,
    transport: Arc<Transport<G>>,
    pub(crate) store: BridgeStore,
}

async fn round<G: Gate + 'static>(
    context: &Arc<DispatchContext>,
    uses: &Arc<SecretUse<G>>,
    workers: &Workers,
    role: &Role,
    callback: Option<&Callback<G>>,
    lack: &mut Lack,
) -> Result<()> {
    let mut lacks = role.lacks(context)?;
    if let Some(custodian) = &context.custodian
        && let Err(error) = custodian
            .require_bridge(context.endpoint()?.principal())
            .await
        && error.outcome() == Outcome::PolicyDenied
    {
        lacks = Some(Missing::Custodian);
    }
    if lacks.is_some() {
        lack.is(lacks.clone());
    }
    let Assembled {
        runtime,
        bridge,
        transport,
        store,
    } = assemble(context, uses, workers, role).await?;
    let handle = role.credential(context)?;
    if let Some(callback) = callback
        && !callback.taking()
    {
        match receiver(
            context,
            &runtime,
            uses,
            bridge.clone(),
            transport.clone(),
            role,
        )
        .await
        {
            Ok(receiver) => callback.take_with(receiver),
            // The platform is asked to send again meanwhile, and mirroring outbound goes on.
            Err(error) => note!(
                Warn,
                Step::Bridge,
                "bridge callback cannot judge deliveries yet",
                outcome = error.outcome()
            ),
        }
    }
    if !matches!(&context.custodian, Some(peer) if peer.names_own_network())
        && let Some(closed) = crate::custody::closed_ports(
            &context.state_dir,
            crate::bound_use::usable(context, handle)
                .await?
                .policy
                .uses
                .iter()
                .filter_map(crate::ops::secret::sent_to),
        )?
    {
        lacks = Some(Missing::Ports(closed.missing));
    }
    let files = AuthenticatedFiles {
        transport: &transport,
        credential: handle,
    };
    let spaces = role.config.spaces.clone();
    let pair_template = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team);
    let reads = if role.config.inbound.is_some() {
        None
    } else if role.platform == BridgePlatform::Slack {
        match Role::configured(context, SLACK_SOCKET)? {
            None => None,
            Some(socket) => match through(context, uses, socket, "receive").await {
                Ok(reader) => Some((Arc::new(reader), socket)),
                Err(error) => {
                    lacks = Some(Missing::Unusable(error.outcome()));
                    None
                }
            },
        }
    } else if role.platform == BridgePlatform::Email {
        // Mail leaves over SMTP and arrives over IMAP: two servers, each with a use of its own.
        match through(context, uses, handle, "receive").await {
            Ok(reader) => Some((Arc::new(reader), handle)),
            Err(error) => {
                lacks = Some(Missing::Unusable(error.outcome()));
                None
            }
        }
    } else {
        Some((transport.clone(), handle))
    };
    lack.is(lacks);
    let report = if let Some((transport, credential)) = reads {
        Service {
            bridge,
            source: CustodianInbound {
                transport,
                credential,
                store,
                clock: Arc::new(rtk_env::SystemClock),
            },
            files,
            spaces,
            pair_template,
        }
        .round()
        .await
    } else {
        Service {
            bridge,
            source: Inbox { store },
            files,
            spaces,
            pair_template,
        }
        .round()
        .await
    };
    for (space, handoff) in &report.handoffs {
        if let Err(error) = handoff {
            note!(
                Warn,
                Step::Bridge,
                "bridge handoff failed",
                space,
                outcome = error.0
            );
        }
    }
    match &report.adopted {
        Err(error) => note!(
            Warn,
            Step::Bridge,
            "bridge adoption failed",
            outcome = error.0
        ),
        Ok(adoptions) => {
            for adoption in adoptions {
                if let rtk_bridges::bridge::Adoption::Rejected(registration, outcome) = adoption {
                    note!(
                        Refused,
                        Step::Bridge,
                        "bridge attachment rejected",
                        registration,
                        outcome
                    );
                }
            }
        }
    }
    if let Err(error) = &report.media {
        note!(
            Warn,
            Step::Bridge,
            "files kept for the provider may have burned",
            outcome = error.0
        );
    }
    for attachment in &report.attachments {
        let registration = attachment.registration;
        match &attachment.mirror {
            Err(error) => {
                note!(
                    Warn,
                    Step::Bridge,
                    "mirror pass failed",
                    registration,
                    outcome = error.0
                );
            }
            Ok(mirror) if let Some(outcome) = &mirror.deferred => {
                note!(
                    Info,
                    Step::Bridge,
                    "mirror pass deferred",
                    registration,
                    outcome
                );
            }
            Ok(_) => {}
        }
        if let Ok(inbound) = &attachment.inbound {
            for outcome in &inbound.dropped {
                note!(
                    Debug,
                    Step::Bridge,
                    "platform event left out",
                    registration,
                    outcome
                );
            }
        }
        match &attachment.inbound {
            Err(error) => {
                note!(
                    Warn,
                    Step::Bridge,
                    "inbound pass failed",
                    registration,
                    outcome = error.0
                );
            }
            Ok(inbound) if let Some(outcome) = &inbound.deferred => {
                note!(
                    Info,
                    Step::Bridge,
                    "inbound pass deferred",
                    registration,
                    outcome
                );
            }
            Ok(_) => {}
        }
        match &attachment.dialogue {
            Err(error) => {
                note!(
                    Warn,
                    Step::Bridge,
                    "dialogue pass failed",
                    registration,
                    outcome = error.0
                );
            }
            Ok(dialogue) if let Some(outcome) = &dialogue.deferred => {
                note!(
                    Info,
                    Step::Bridge,
                    "dialogue pass deferred",
                    registration,
                    outcome
                );
            }
            Ok(dialogue) => {
                for outcome in &dialogue.waiting {
                    note!(
                        Debug,
                        Step::Bridge,
                        "consent to a bridged pair waits",
                        registration,
                        outcome
                    );
                }
            }
        }
        if let Err(error) = &attachment.starts {
            note!(
                Warn,
                Step::Bridge,
                "start pass failed",
                registration,
                outcome = error.0
            );
        }
    }
    Ok(())
}
