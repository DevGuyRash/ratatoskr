//! Content-free push pings (§5, §11.4).
//!
//! A ping says only "you have something on broker X": its payload is the broker's ID and
//! nothing else, so APNs and FCM learn that a ping was sent to a device, and when (§3.3). The
//! device then fetches over WSS; a forged ping costs it a fetch and nothing more, and endpoints
//! rate-limit pings locally. The broker sends a ping only for a granted wake to a device with no
//! live session, and rate-limits pings per device. Where a partner's server orders the space, it
//! tells the device's home server, which holds the registration ([`ping`]).
//!
//! The provider transports need operator credentials: without them, registration answers
//! `capability-absent` and nothing is substituted. FCM runs over its HTTP v1 API as a service
//! account ([`Fcm`]), through `rtk-net` like all egress, and is exercised against a conforming
//! fake (architecture §10). APNs uses `Network::send_http2` with ALPN `h2` and the same TLS 1.3
//! profile. Its provider token is read from the configured file handle at dispatch time, so
//! rotation needs no restart. [`RecordingPush`] records pings for tests.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method};
use rtk_env::Clock;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::DeviceAddress;
use rtk_proto::BrokerId;
use rtk_types::{DurationMs, HasOutcome, Outcome, Timestamp};

use crate::error::{BrokerError, BrokerResult};
use crate::wire::PushPlatform;

/// The entire content of a push ping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushPing {
    /// The device pinged.
    pub device: DeviceAddress,
    /// The platform it registered with.
    pub platform: PushPlatform,
    /// "You have something on broker X."
    pub broker: BrokerId,
    /// When the ping was sent.
    pub at: Timestamp,
}

/// A push provider seam.
pub trait PushDispatcher: Send + Sync {
    /// Register `device`'s token on `platform`; `capability-absent` when the platform's
    /// credentials are not configured.
    fn register(
        &self,
        device: DeviceAddress,
        platform: PushPlatform,
        token: &[u8],
    ) -> Result<(), Outcome>;

    /// Forget `device`'s token on `platform`.
    fn withdraw(&self, device: DeviceAddress, platform: PushPlatform);

    /// Send a content-free ping to a registered device; `capability-absent` when it has no
    /// registration.
    fn ping(
        &self,
        ping: PushPing,
    ) -> Pin<Box<dyn Future<Output = Result<(), Outcome>> + Send + '_>>;
}

/// The FCM HTTP v1 API's origin.
pub const FCM_ENDPOINT: &str = "https://fcm.googleapis.com";
/// The OAuth scope an FCM send needs.
const FCM_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
/// How long a requested access token lives.
const TOKEN_LIFETIME_S: u64 = 3_600;
/// An access token is replaced this long before it expires.
const TOKEN_MARGIN: DurationMs = DurationMs::from_secs(60);
/// The largest registration token kept.
const MAX_REGISTRATION: usize = 4_096;

/// The fields of a Google service account key the broker uses.
#[derive(Deserialize)]
struct ServiceAccount {
    project_id: String,
    private_key_id: String,
    private_key: String,
    client_email: String,
    token_uri: String,
}

/// An OAuth token response.
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
}

/// FCM over its HTTP v1 API, authenticated as a service account: each ping is a data message
/// naming only the broker, sent through `rtk-net`. The OAuth access token comes from the service
/// account's signed assertion (RFC 7523) and is reused until shortly before it expires; the
/// RS256 signature runs on a one-thread compute pool of its own.
pub struct Fcm {
    project: String,
    client_email: String,
    key_id: String,
    key: Arc<dyn rustls::sign::SigningKey>,
    token_uri: String,
    endpoint: String,
    network: rtk_net::Network,
    clock: Arc<dyn Clock>,
    compute: rtk_crypto::ComputePool,
    token: tokio::sync::Mutex<Option<(Zeroizing<String>, Timestamp)>>,
}

fn provider_pool() -> BrokerResult<rtk_crypto::ComputePool> {
    rtk_crypto::ComputePool::new(NonZeroUsize::MIN, crate::broker::PUSH_WORKERS)
        .map_err(|_| BrokerError::Config("push provider worker unavailable".into()))
}

impl Fcm {
    /// From a service account key (the JSON Google issues), sending through `network` to
    /// `endpoint` ([`FCM_ENDPOINT`] in production).
    pub fn new(
        service_account: &[u8],
        network: rtk_net::Network,
        endpoint: &str,
        clock: Arc<dyn Clock>,
    ) -> BrokerResult<Self> {
        let config = |what: &str| BrokerError::Config(format!("FCM service account: {what}"));
        let account: ServiceAccount = serde_json::from_slice(service_account)
            .map_err(|_| config("not a service account key"))?;
        let pem = Zeroizing::new(account.private_key);
        let der = PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes())
            .map_err(|_| config("the private key is not a PKCS#8 PEM key"))?;
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::Pkcs8(der))
            .map_err(|_| config("unusable private key"))?;
        if key
            .choose_scheme(&[rustls::SignatureScheme::RSA_PKCS1_SHA256])
            .is_none()
        {
            return Err(config("the private key cannot sign RS256"));
        }
        for url in [account.token_uri.as_str(), endpoint] {
            rtk_net::Destination::parse(url).map_err(|_| config("unusable URL"))?;
        }
        Ok(Self {
            project: account.project_id,
            client_email: account.client_email,
            key_id: account.private_key_id,
            key,
            token_uri: account.token_uri,
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            network,
            clock,
            compute: provider_pool()?,
            token: tokio::sync::Mutex::new(None),
        })
    }

    /// The production network: public roots, the system resolver, the default egress policy.
    pub fn network(clock: Arc<dyn Clock>) -> BrokerResult<rtk_net::Network> {
        let unusable = |_| BrokerError::Config("FCM: no usable network".into());
        let tls = rtk_net::tls::ClientTls::new(rtk_net::tls::TrustRoots::Public, None, None, clock)
            .map_err(unusable)?;
        let dns = rtk_net::SystemDns::new().map_err(unusable)?;
        Ok(rtk_net::Network::new(
            rtk_net::NetworkPolicy::default(),
            Arc::new(dns),
            tls,
        ))
    }

    /// The signed assertion asking for an access token.
    async fn assertion(&self, now: Timestamp) -> Result<String, Outcome> {
        let encode = |value: &serde_json::Value| {
            data_encoding::BASE64URL_NOPAD.encode(value.to_string().as_bytes())
        };
        let issued = now.as_millis() / 1_000;
        let header = json!({ "alg": "RS256", "typ": "JWT", "kid": self.key_id });
        let claims = json!({
            "iss": self.client_email,
            "scope": FCM_SCOPE,
            "aud": self.token_uri,
            "iat": issued,
            "exp": issued + TOKEN_LIFETIME_S,
        });
        let input = format!("{}.{}", encode(&header), encode(&claims));
        let key = self.key.clone();
        let message = input.clone().into_bytes();
        let signature = self
            .compute
            .submit(move || {
                key.choose_scheme(&[rustls::SignatureScheme::RSA_PKCS1_SHA256])
                    .and_then(|signer| signer.sign(&message).ok())
            })
            .map_err(|error| error.outcome())?
            .await
            .map_err(|error| error.outcome())?
            .ok_or(Outcome::Failed)?;
        Ok(format!(
            "{input}.{}",
            data_encoding::BASE64URL_NOPAD.encode(&signature)
        ))
    }

    /// A current access token, requested when there is none or it is about to expire.
    async fn access_token(&self) -> Result<Zeroizing<String>, Outcome> {
        let mut cached = self.token.lock().await;
        let now = self.clock.now();
        if let Some((token, expires)) = cached.as_ref()
            && now.saturating_add(TOKEN_MARGIN) < *expires
        {
            return Ok(token.clone());
        }
        let assertion = self.assertion(now).await?;
        let body = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}"
        );
        let response = self
            .post(
                &self.token_uri,
                "application/x-www-form-urlencoded",
                None,
                body.into_bytes(),
            )
            .await?;
        if !response.status.is_success() {
            return Err(Outcome::TargetUnavailable);
        }
        let granted: TokenResponse =
            serde_json::from_slice(&response.body).map_err(|_| Outcome::TargetUnavailable)?;
        let token = Zeroizing::new(granted.access_token);
        let expires = now.saturating_add(DurationMs::from_secs(granted.expires_in));
        *cached = Some((token.clone(), expires));
        Ok(token)
    }

    /// POST `body` to `url` through `rtk-net`.
    async fn post(
        &self,
        url: &str,
        content_type: &'static str,
        bearer: Option<&str>,
        body: Vec<u8>,
    ) -> Result<rtk_net::HttpResponse, Outcome> {
        let destination =
            rtk_net::Destination::parse(url).map_err(|_| Outcome::TargetUnavailable)?;
        let mut request =
            rtk_net::HttpRequest::new(Method::POST, destination, Zeroizing::new(body));
        request
            .headers
            .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        if let Some(token) = bearer {
            let value = Zeroizing::new(format!("Bearer {token}"));
            let mut value =
                HeaderValue::from_str(&value).map_err(|_| Outcome::TargetUnavailable)?;
            value.set_sensitive(true);
            request.headers.insert(AUTHORIZATION, value);
        }
        let limits = rtk_net::Limits {
            request_bytes: 64 * 1_024,
            response_bytes: 64 * 1_024,
            ..rtk_net::Limits::default()
        };
        self.network
            .send(request, limits, rtk_net::SendProgress::default())
            .await
            .map_err(|_| Outcome::TargetUnavailable)
    }

    /// Send a content-free ping to the device holding `registration`: `not-found` when FCM no
    /// longer knows the registration, `target-unavailable` when FCM cannot be reached or
    /// refuses.
    async fn send(&self, registration: &[u8], broker: BrokerId) -> Result<(), Outcome> {
        let token = self.access_token().await?;
        let registration = std::str::from_utf8(registration).map_err(|_| Outcome::Malformed)?;
        let message = json!({
            "message": {
                "token": registration,
                "data": { "broker": data_encoding::HEXLOWER.encode(&broker.0) },
                "android": { "priority": "HIGH" },
            }
        });
        let url = format!(
            "{}/v1/projects/{}/messages:send",
            self.endpoint, self.project
        );
        let response = self
            .post(
                &url,
                "application/json",
                Some(&token),
                message.to_string().into_bytes(),
            )
            .await?;
        match response.status.as_u16() {
            200 => Ok(()),
            401 => {
                // The token was revoked or expired early: the next ping asks for another.
                *self.token.lock().await = None;
                Err(Outcome::TargetUnavailable)
            }
            404 => Err(Outcome::NotFound),
            _ => Err(Outcome::TargetUnavailable),
        }
    }
}

/// The production APNs provider API.
pub const APNS_ENDPOINT: &str = "https://api.push.apple.com";

/// Content-free background APNs notifications over the checked HTTP/2 network profile.
/// Configuration retains only the provider-token file handle and the public application topic.
pub struct Apns {
    reader: rtk_crypto::ComputePool,
    provider_token_file: std::path::PathBuf,
    topic: HeaderValue,
    network: rtk_net::Network,
    endpoint: String,
}
impl Apns {
    pub fn new(
        provider_token_file: std::path::PathBuf,
        topic: &str,
        network: rtk_net::Network,
        endpoint: &str,
    ) -> BrokerResult<Self> {
        let invalid =
            || BrokerError::Config("APNs: unusable token handle, topic or endpoint".into());
        if rtk_crypto::private_fs::open(&provider_token_file).is_err()
            || topic.is_empty()
            || topic.len() > 255
        {
            return Err(invalid());
        }
        let topic = HeaderValue::from_str(topic).map_err(|_| invalid())?;
        rtk_net::Destination::parse(endpoint).map_err(|_| invalid())?;
        Ok(Self {
            reader: provider_pool()?,
            provider_token_file,
            topic,
            network,
            endpoint: endpoint.trim_end_matches('/').into(),
        })
    }

    async fn send(&self, registration: &[u8], broker: BrokerId) -> Result<(), Outcome> {
        use std::io::Read;
        let device_token = std::str::from_utf8(registration).map_err(|_| Outcome::Malformed)?;
        if !apns_registration(registration) {
            return Err(Outcome::Malformed);
        }
        let path = self.provider_token_file.clone();
        let token = self
            .reader
            .submit(move || {
                let file =
                    rtk_crypto::private_fs::open(path).map_err(|_| Outcome::CapabilityAbsent)?;
                let mut bytes = Zeroizing::new(Vec::with_capacity(8193));
                file.take(8193)
                    .read_to_end(&mut bytes)
                    .map_err(|_| Outcome::TargetUnavailable)?;
                Ok::<_, Outcome>(bytes)
            })
            .map_err(|error| error.outcome())?
            .await
            .map_err(|error| error.outcome())??;
        if token.len() > 8192 {
            return Err(Outcome::Malformed);
        }
        let token = std::str::from_utf8(&token)
            .map_err(|_| Outcome::Malformed)?
            .trim();
        if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(Outcome::Malformed);
        }
        let value = Zeroizing::new(format!("bearer {token}"));
        let mut authorization = HeaderValue::from_str(&value).map_err(|_| Outcome::Malformed)?;
        authorization.set_sensitive(true);
        let url = format!("{}/3/device/{device_token}", self.endpoint);
        let destination = rtk_net::Destination::parse(&url).map_err(|_| Outcome::Malformed)?;
        let mut headers = http::HeaderMap::new();
        headers.insert(AUTHORIZATION, authorization);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert("apns-topic", self.topic.clone());
        headers.insert("apns-push-type", HeaderValue::from_static("background"));
        headers.insert("apns-priority", HeaderValue::from_static("5"));
        headers.insert("apns-expiration", HeaderValue::from_static("0"));
        let body = json!({ "aps": { "content-available": 1 }, "broker": data_encoding::HEXLOWER.encode(broker.as_bytes()) });
        let response = self
            .network
            .send_http2(
                rtk_net::HttpRequest {
                    method: Method::POST,
                    destination,
                    headers,
                    body: Zeroizing::new(body.to_string().into_bytes()),
                },
                rtk_net::Limits {
                    request_bytes: 4096,
                    response_bytes: 4096,
                    ..rtk_net::Limits::default()
                },
                rtk_net::SendProgress::default(),
            )
            .await
            .map_err(|_| Outcome::TargetUnavailable)?;
        match response.status.as_u16() {
            200 => Ok(()),
            410 => Err(Outcome::NotFound),
            400 if serde_json::from_slice::<serde_json::Value>(&response.body)
                .ok()
                .and_then(|value| {
                    value
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                })
                .is_some_and(|reason| {
                    matches!(reason.as_str(), "BadDeviceToken" | "DeviceTokenNotForTopic")
                }) =>
            {
                Err(Outcome::NotFound)
            }
            _ => Err(Outcome::TargetUnavailable),
        }
    }
}
fn apns_registration(token: &[u8]) -> bool {
    !token.is_empty()
        && token.len() <= MAX_REGISTRATION
        && token.len().is_multiple_of(2)
        && token.iter().all(u8::is_ascii_hexdigit)
}

type ProviderRegistrations = BTreeMap<(DeviceAddress, PushPlatform), Zeroizing<Vec<u8>>>;

/// APNs and FCM as configured. Missing credentials yield `capability-absent`.
pub struct ProviderPush {
    apns: Option<Apns>,
    fcm: Option<Fcm>,
    registrations: Mutex<ProviderRegistrations>,
}

impl ProviderPush {
    /// From the providers constructed with configured credential handles.
    pub fn new(apns: Option<Apns>, fcm: Option<Fcm>) -> Self {
        Self {
            apns,
            fcm,
            registrations: Mutex::new(BTreeMap::new()),
        }
    }
}

impl PushDispatcher for ProviderPush {
    fn register(
        &self,
        device: DeviceAddress,
        platform: PushPlatform,
        token: &[u8],
    ) -> Result<(), Outcome> {
        match platform {
            PushPlatform::Fcm if self.fcm.is_some() => {
                if token.is_empty() || token.len() > MAX_REGISTRATION {
                    return Err(Outcome::Malformed);
                }
                self.registrations
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert((device, platform), Zeroizing::new(token.to_vec()));
                Ok(())
            }
            PushPlatform::Apns if self.apns.is_some() => {
                if !apns_registration(token) {
                    return Err(Outcome::Malformed);
                }
                self.registrations
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert((device, platform), Zeroizing::new(token.to_vec()));
                Ok(())
            }
            PushPlatform::Apns | PushPlatform::Fcm => Err(Outcome::CapabilityAbsent),
        }
    }

    fn withdraw(&self, device: DeviceAddress, platform: PushPlatform) {
        self.registrations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(device, platform));
    }

    fn ping(
        &self,
        ping: PushPing,
    ) -> Pin<Box<dyn Future<Output = Result<(), Outcome>> + Send + '_>> {
        Box::pin(async move {
            let registration = self
                .registrations
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&(ping.device, ping.platform))
                .cloned()
                .ok_or(Outcome::CapabilityAbsent)?;
            let sent = match ping.platform {
                PushPlatform::Apns => {
                    self.apns
                        .as_ref()
                        .ok_or(Outcome::CapabilityAbsent)?
                        .send(&registration, ping.broker)
                        .await
                }
                PushPlatform::Fcm => {
                    self.fcm
                        .as_ref()
                        .ok_or(Outcome::CapabilityAbsent)?
                        .send(&registration, ping.broker)
                        .await
                }
            };
            if sent == Err(Outcome::NotFound) {
                // The provider dropped the registration: so does the broker.
                let mut registrations =
                    self.registrations.lock().unwrap_or_else(|e| e.into_inner());
                let key = (ping.device, ping.platform);
                if registrations.get(&key) == Some(&registration) {
                    registrations.remove(&key);
                }
            }
            sent
        })
    }
}

/// A recording fake: accepts every registration and records every ping.
#[derive(Default)]
pub struct RecordingPush {
    registrations: Mutex<BTreeMap<DeviceAddress, (PushPlatform, Vec<u8>)>>,
    pings: Mutex<Vec<PushPing>>,
}

impl RecordingPush {
    /// An empty recorder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every ping sent so far.
    pub fn pings(&self) -> Vec<PushPing> {
        self.pings.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl PushDispatcher for RecordingPush {
    fn register(
        &self,
        device: DeviceAddress,
        platform: PushPlatform,
        token: &[u8],
    ) -> Result<(), Outcome> {
        self.registrations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(device, (platform, token.to_vec()));
        Ok(())
    }

    fn withdraw(&self, device: DeviceAddress, _: PushPlatform) {
        self.registrations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&device);
    }

    fn ping(
        &self,
        ping: PushPing,
    ) -> Pin<Box<dyn Future<Output = Result<(), Outcome>> + Send + '_>> {
        let registered = self
            .registrations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ping.device)
            .is_some_and(|(platform, _)| *platform == ping.platform);
        if registered {
            self.pings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(ping);
        }
        Box::pin(async move {
            if registered {
                Ok(())
            } else {
                Err(Outcome::CapabilityAbsent)
            }
        })
    }
}

/// Which platform each device registered (kept by the broker to address pings).
#[derive(Default)]
pub(crate) struct Registrations {
    devices: Mutex<BTreeMap<DeviceAddress, PushPlatform>>,
}

impl Registrations {
    pub(crate) fn insert(&self, device: DeviceAddress, platform: PushPlatform) {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(device, platform);
    }

    pub(crate) fn remove(&self, device: DeviceAddress) {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&device);
    }

    pub(crate) fn platform(&self, device: DeviceAddress) -> Option<PushPlatform> {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&device)
            .copied()
    }
}

/// Offer a ping for `device` if it registered here and has no live session. Whether it registered
/// here: the caller asks another server about one that did not.
pub(crate) fn ping<P, J>(
    shared: &crate::context::Shared<P, J>,
    device: DeviceAddress,
    now: Timestamp,
) -> bool
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    let Some(platform) = shared.push_registrations.platform(device) else {
        return false;
    };
    if !shared.hub.is_online(device)
        && shared.limiter.allow(
            "push-ping",
            &[(crate::limits::Subject::Device(device), shared.rates.pings)],
            now,
        )
    {
        shared.push_queue.offer(PushPing {
            device,
            platform,
            broker: shared.broker_id(),
            at: now,
        });
    }
    true
}

/// The push worker pool's queue (§15.1: dispatch to providers runs on its own bounded pool, never
/// on the sequencing path). A device already waiting for a ping is not queued twice (one ping
/// says everything a second would), and a full queue drops the ping: a ping is a content-free
/// hint, and the device fetches everything on its next connection anyway.
pub(crate) struct PushQueue {
    tx: mpsc::Sender<PushPing>,
    pending: Mutex<HashSet<DeviceAddress>>,
}

impl PushQueue {
    /// A queue of `capacity` pings and its receiving end, for the workers.
    pub(crate) fn new(capacity: usize) -> (Self, mpsc::Receiver<PushPing>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            Self {
                tx,
                pending: Mutex::new(HashSet::new()),
            },
            rx,
        )
    }

    /// Queue a ping unless one is already waiting for the device or the queue is full.
    pub(crate) fn offer(&self, ping: PushPing) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if !pending.insert(ping.device) {
            return;
        }
        if self.tx.try_send(ping).is_err() {
            pending.remove(&ping.device);
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Delivery,
                "push queue full; ping not sent",
                principal = ping.device.0,
                device = ping.device.1
            );
        }
    }

    /// A worker took the device's ping.
    pub(crate) fn taken(&self, device: DeviceAddress) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&device);
    }
}
