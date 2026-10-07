//! RFC 9458 encapsulation and a header-free relay, with §25 A4 client selection.
//! The assembler supplies gateway statements only after `rtk-kt` has verified the
//! operator signature, inclusion, witness quorum and head. This crate independently
//! enforces freshness, advance publication, one key per day, and suspension.
use crate::{
    Destination, HttpRequest, HttpResponse, Limits, Network, Origin, Protocol, SendProgress,
    error::{Error, ErrorKind, Result},
};
use ed25519_dalek::{Signature, VerifyingKey};
use ohttp::{
    ClientRequest, ClientResponse, KeyConfig, Server, ServerResponse, SymmetricSuite,
    hpke::{Aead, Kdf, Kem},
};
use rtk_types::{DurationMs, OperatingParty, Timestamp, defaults};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::Cursor;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

const MAX_ENCAPSULATED: usize = 1024 * 1024;
const MAX_CONFIG: usize = 4096;
pub const RELAY_LIST_SIGNATURE_DOMAIN: &[u8] = b"ratatoskr.ohttp-relay-list/1\0";
pub const DIRECT_FETCH_DISCLOSURE: &str = "The host sees the fetch IP.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UtcDay(u64);
impl UtcDay {
    pub fn at(now: Timestamp) -> Self {
        Self(now.as_millis() / 86_400_000)
    }
    pub fn start(self) -> Timestamp {
        Timestamp::from_millis(self.0 * 86_400_000)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelaySource {
    ReleaseChannel,
    Organization,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayProtection {
    ObliviousConditional,
    UserSet,
    DirectFetchEquivalent,
}
impl RelayProtection {
    pub fn label(self) -> &'static str {
        match self {
            Self::ObliviousConditional => {
                "enforced-conditional on the relay and the broker not colluding"
            }
            Self::UserSet => "user-set",
            Self::DirectFetchEquivalent => "direct fetch: no oblivious protection",
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorIdentity {
    pub operator: Option<OperatingParty>,
    pub infrastructure: Option<OperatingParty>,
}
impl OperatorIdentity {
    fn separate_from(&self, target: &Self) -> bool {
        match (
            &self.operator,
            &self.infrastructure,
            &target.operator,
            &target.infrastructure,
        ) {
            (Some(a), Some(b), Some(c), Some(d)) => a != c && b != d,
            _ => false,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayEntry {
    url: String,
    identity: OperatorIdentity,
    registered_gateways: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListPayload {
    expires: Timestamp,
    relays: Vec<RelayEntry>,
}

/// A signed release/org list. Sign `RELAY_LIST_SIGNATURE_DOMAIN || json_bytes`.
/// Bytes are opaque to signatures; no provisional Ratatoskr core wire codec is used.
/// JSON fields: `expires` (Timestamp milliseconds), `relays` (url, identity, and
/// registered_gateways as canonical origins). Pin the release/org key out of band.
pub struct SignedRelayList {
    payload: ListPayload,
    source: RelaySource,
}
impl SignedRelayList {
    pub fn verify(
        bytes: &[u8],
        signature: &[u8; 64],
        key: &VerifyingKey,
        source: RelaySource,
    ) -> Result<Self> {
        if bytes.len() > 64 * 1024 {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        let mut signed = RELAY_LIST_SIGNATURE_DOMAIN.to_vec();
        signed.extend_from_slice(bytes);
        key.verify_strict(&signed, &Signature::from_bytes(signature))
            .map_err(|_| Error::new(ErrorKind::RelayNotAllowed))?;
        let payload: ListPayload =
            serde_json::from_slice(bytes).map_err(|_| Error::new(ErrorKind::RelayNotAllowed))?;
        if payload.relays.len() > 128 {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        for relay in &payload.relays {
            if Destination::parse(&relay.url)?.protocol() != Protocol::Https
                || relay.registered_gateways.len() > 128
            {
                return Err(Error::new(ErrorKind::RelayNotAllowed));
            }
            for gateway in &relay.registered_gateways {
                Origin::parse(gateway)?;
            }
        }
        Ok(Self { payload, source })
    }
    /// Fetcher choice only; callers never use a broker-supplied relay URL here.
    pub fn select(
        &self,
        index: usize,
        target: &Origin,
        host: &OperatorIdentity,
        now: Timestamp,
    ) -> Result<SelectedRelay> {
        if now >= self.payload.expires {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        let relay = self
            .payload
            .relays
            .get(index)
            .ok_or_else(|| Error::new(ErrorKind::RelayNotAllowed))?;
        if !relay
            .registered_gateways
            .iter()
            .any(|origin| origin == target.as_str())
        {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        Ok(SelectedRelay {
            destination: Destination::parse(&relay.url)?,
            target: target.clone(),
            protection: if relay.identity.separate_from(host) {
                RelayProtection::ObliviousConditional
            } else {
                RelayProtection::DirectFetchEquivalent
            },
            expires: self.payload.expires,
            source: Some(self.source),
        })
    }
}

pub struct SelectedRelay {
    destination: Destination,
    target: Origin,
    protection: RelayProtection,
    expires: Timestamp,
    source: Option<RelaySource>,
}
impl SelectedRelay {
    /// Explicit manual configuration is always `user-set`, regardless of operator claims.
    pub fn user_set(destination: Destination, target: Origin) -> Result<Self> {
        if destination.protocol() != Protocol::Https {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        Ok(Self {
            destination,
            target,
            protection: RelayProtection::UserSet,
            expires: Timestamp::from_millis(u64::MAX),
            source: None,
        })
    }
    pub fn protection(&self) -> RelayProtection {
        self.protection
    }
    pub fn source(&self) -> Option<RelaySource> {
        self.source
    }
}

/// Authenticated facts supplied by the KT assembler, not a self-asserted network
/// document. `configurations` includes every gateway/config seen for this UTC day.
pub struct WitnessedGatewayStatement {
    pub broker: Origin,
    pub day: UtcDay,
    pub published_at: Timestamp,
    pub witnessed_head_at: Timestamp,
    pub configurations: Vec<(Destination, Vec<u8>)>,
    pub revoked: bool,
}
pub struct GatewayKeyState {
    broker: Origin,
    day: Option<UtcDay>,
    digest: Option<[u8; 32]>,
    suspended: bool,
    usable: Arc<AtomicBool>,
}
pub struct AcceptedGatewayConfig {
    broker: Origin,
    day: UtcDay,
    gateway: Destination,
    encoded: Vec<u8>,
    fresh_until: Timestamp,
    usable: Arc<AtomicBool>,
}
impl GatewayKeyState {
    pub fn new(broker: Origin) -> Self {
        Self {
            broker,
            day: None,
            digest: None,
            suspended: false,
            usable: Arc::new(AtomicBool::new(true)),
        }
    }
    pub fn observe(
        &mut self,
        statement: WitnessedGatewayStatement,
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> Result<AcceptedGatewayConfig> {
        defaults::Param::KtMaxStaleness
            .check(defaults::Value::Duration(max_staleness))
            .map_err(|_| Error::new(ErrorKind::GatewayConfigStale))?;
        let today = UtcDay::at(now);
        if self.day.is_some_and(|day| day > today) {
            return Err(Error::new(ErrorKind::GatewayConfigStale));
        }
        if self.day != Some(today) {
            self.usable.store(false, Ordering::Release);
            self.usable = Arc::new(AtomicBool::new(true));
            self.day = Some(today);
            self.digest = None;
            self.suspended = false;
        }
        if statement.broker != self.broker || statement.day != today {
            return Err(Error::new(ErrorKind::GatewayConfigStale));
        }
        if statement.revoked || statement.configurations.len() != 1 {
            self.suspended = true;
        }
        if self.suspended {
            self.usable.store(false, Ordering::Release);
            return Err(Error::new(ErrorKind::GatewaySuspended));
        }
        if statement.published_at >= today.start()
            || statement.witnessed_head_at < statement.published_at
            || now
                .checked_since(statement.witnessed_head_at)
                .is_none_or(|age| age > max_staleness)
        {
            return Err(Error::new(ErrorKind::GatewayConfigStale));
        }
        let (gateway, encoded) = statement
            .configurations
            .into_iter()
            .next()
            .ok_or_else(|| Error::new(ErrorKind::GatewaySuspended))?;
        if gateway.protocol() != Protocol::Https || encoded.len() > MAX_CONFIG {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        let mut digest = Sha256::new();
        digest.update(gateway.url().as_bytes());
        digest.update(&encoded);
        let digest: [u8; 32] = digest.finalize().into();
        if self.digest.is_some_and(|previous| previous != digest) {
            self.suspended = true;
            self.usable.store(false, Ordering::Release);
            return Err(Error::new(ErrorKind::GatewaySuspended));
        }
        ClientRequest::from_encoded_config(&encoded)
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        self.digest = Some(digest);
        Ok(AcceptedGatewayConfig {
            broker: self.broker.clone(),
            day: today,
            gateway,
            encoded,
            fresh_until: statement.witnessed_head_at.saturating_add(max_staleness),
            usable: self.usable.clone(),
        })
    }
}
impl AcceptedGatewayConfig {
    pub fn gateway(&self) -> &Destination {
        &self.gateway
    }
    fn check(&self, now: Timestamp) -> Result<()> {
        if !self.usable.load(Ordering::Acquire) {
            return Err(Error::new(ErrorKind::GatewaySuspended));
        }
        if UtcDay::at(now) != self.day || now > self.fresh_until {
            return Err(Error::new(ErrorKind::GatewayConfigStale));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub enum UnauthenticatedRead {
    LinkBox,
    L0Handle,
    LocatorPage,
    DirectorySearch,
    KeyTransparency,
}
pub struct EncapsulatedRequest {
    pub body: Vec<u8>,
    response: ClientResponse,
}
impl EncapsulatedRequest {
    pub fn create(
        config: &AcceptedGatewayConfig,
        destination: &Destination,
        _purpose: UnauthenticatedRead,
        now: Timestamp,
    ) -> Result<Self> {
        config.check(now)?;
        if destination.protocol() != Protocol::Https || destination.origin() != &config.broker {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        let mut path = destination.url.path().to_owned();
        if let Some(query) = destination.url.query() {
            path.push('?');
            path.push_str(query);
        }
        let message = bhttp::Message::request(
            b"GET".to_vec(),
            b"https".to_vec(),
            destination.authority().as_bytes().to_vec(),
            path.into_bytes(),
        );
        let mut bytes = Zeroizing::new(Vec::new());
        message
            .write_bhttp(bhttp::Mode::KnownLength, &mut *bytes)
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        let (body, response) = ClientRequest::from_encoded_config(&config.encoded)
            .and_then(|request| request.encapsulate(&bytes))
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        Ok(Self { body, response })
    }
    pub fn decapsulate(self, response: &[u8], limits: Limits) -> Result<HttpResponse> {
        if response.len() > MAX_ENCAPSULATED {
            return Err(Error::new(ErrorKind::ResponseTooLarge));
        }
        let decoded = Zeroizing::new(
            self.response
                .decapsulate(response)
                .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?,
        );
        let message = bhttp::Message::read_bhttp(&mut Cursor::new(&decoded[..]))
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        let status = message
            .control()
            .status()
            .ok_or_else(|| Error::new(ErrorKind::InvalidOhttp))?
            .code();
        let status =
            http::StatusCode::from_u16(status).map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        if status.is_redirection() {
            return Err(Error::new(ErrorKind::Redirect));
        }
        if message.content().len() > limits.response_bytes {
            return Err(Error::new(ErrorKind::ResponseTooLarge));
        }
        Ok(HttpResponse {
            status,
            headers: http::HeaderMap::new(),
            body: Zeroizing::new(message.content().to_vec()),
            first_byte_written: true,
            internal_exception: None,
        })
    }
}

/// One daily OHTTP private key. Persist the zeroizing IKM in the encrypted key store;
/// reconstruction with the same IKM yields the identical public configuration.
pub struct Gateway {
    day: UtcDay,
    origin: Origin,
    server: Server,
    encoded: Vec<u8>,
}
impl Gateway {
    pub fn generate_seed(rng: &mut dyn rand_core::CryptoRngCore) -> Result<Zeroizing<[u8; 32]>> {
        let mut seed = Zeroizing::new([0; 32]);
        rng.try_fill_bytes(&mut *seed)
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        Ok(seed)
    }
    pub fn new(day: UtcDay, origin: Origin, seed: Zeroizing<[u8; 32]>) -> Result<Self> {
        // Constants only: ohttp panics on unsupported/empty suites or missing private keys.
        let config = KeyConfig::derive(
            (day.0 % 256) as u8,
            Kem::X25519Sha256,
            vec![
                SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
                SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm),
            ],
            &seed[..],
        )
        .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        let encoded = config
            .encode()
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        let server = Server::new(config).map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        Ok(Self {
            day,
            origin,
            server,
            encoded,
        })
    }
    pub fn configuration(&self) -> &[u8] {
        &self.encoded
    }
    pub fn decapsulate(
        &self,
        body: &[u8],
        now: Timestamp,
    ) -> Result<(Destination, GatewayResponse)> {
        if UtcDay::at(now) != self.day || body.len() > MAX_ENCAPSULATED {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        let (request, response) = self
            .server
            .decapsulate(body)
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        let request = Zeroizing::new(request);
        let message = bhttp::Message::read_bhttp(&mut Cursor::new(&request[..]))
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        let control = message.control();
        if control.method() != Some(b"GET".as_slice())
            || control.scheme() != Some(b"https".as_slice())
            || !message.content().is_empty()
            || !message.trailer().is_empty()
            || !message.header().fields().is_empty()
        {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        fn text(part: Option<&[u8]>) -> Result<&str> {
            part.and_then(|bytes| std::str::from_utf8(bytes).ok())
                .ok_or_else(|| Error::new(ErrorKind::InvalidOhttp))
        }
        let authority = text(control.authority())?;
        let path = text(control.path())?;
        if !path.starts_with('/') || path.starts_with("//") {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        let destination = Destination::parse(&format!("https://{authority}{path}"))?;
        if destination.origin() != &self.origin {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        Ok((destination, GatewayResponse(response)))
    }
}
pub struct GatewayResponse(ServerResponse);
impl GatewayResponse {
    pub fn encapsulate(self, status: http::StatusCode, body: &[u8]) -> Result<Vec<u8>> {
        if body.len() > MAX_ENCAPSULATED - 1024 {
            return Err(Error::new(ErrorKind::ResponseTooLarge));
        }
        let status = status
            .as_u16()
            .try_into()
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        let mut message = bhttp::Message::response(status);
        message.write_content(body);
        let mut bytes = Zeroizing::new(Vec::new());
        message
            .write_bhttp(bhttp::Mode::KnownLength, &mut *bytes)
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        self.0
            .encapsulate(&bytes)
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))
    }
}

/// A relay has a fixed deployment gateway, never an inbound client-selected target.
/// Taking only ciphertext means client IP, cookies and authorization headers cannot
/// accidentally be copied to the gateway.
pub struct RelayForwarder {
    network: Network,
    gateway: Destination,
}
impl RelayForwarder {
    pub fn new(network: Network, gateway: Destination) -> Result<Self> {
        if gateway.protocol() != Protocol::Https {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        Ok(Self { network, gateway })
    }
    pub async fn forward(&self, ciphertext: &[u8], limits: Limits) -> Result<Zeroizing<Vec<u8>>> {
        post_ohttp(&self.network, self.gateway.clone(), ciphertext, limits).await
    }
}
async fn post_ohttp(
    network: &Network,
    destination: Destination,
    ciphertext: &[u8],
    limits: Limits,
) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() > MAX_ENCAPSULATED {
        return Err(Error::new(ErrorKind::RequestTooLarge));
    }
    let mut request = HttpRequest::new(
        http::Method::POST,
        destination,
        Zeroizing::new(ciphertext.to_vec()),
    );
    request.headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("message/ohttp-req"),
    );
    request.headers.insert(
        http::header::ACCEPT,
        http::HeaderValue::from_static("message/ohttp-res"),
    );
    let response = network
        .send(
            request,
            Limits {
                response_bytes: limits
                    .response_bytes
                    .saturating_add(1024)
                    .min(MAX_ENCAPSULATED),
                ..limits
            },
            SendProgress::default(),
        )
        .await?;
    if response.status != http::StatusCode::OK
        || response
            .headers
            .get(http::header::CONTENT_TYPE)
            .is_none_or(|value| value != "message/ohttp-res")
    {
        return Err(Error::new(ErrorKind::InvalidOhttp));
    }
    Ok(response.body)
}
pub struct ObliviousFetch<'a> {
    pub relay: &'a SelectedRelay,
    pub config: &'a AcceptedGatewayConfig,
    pub destination: &'a Destination,
    pub purpose: UnauthenticatedRead,
    pub now: Timestamp,
    pub limits: Limits,
    pub disclosure: Option<&'a DirectFetchPermit>,
}
impl Network {
    pub async fn oblivious_fetch(&self, fetch: ObliviousFetch<'_>) -> Result<HttpResponse> {
        let ObliviousFetch {
            relay,
            config,
            destination,
            purpose,
            now,
            limits,
            disclosure,
        } = fetch;
        if now >= relay.expires || relay.target != *destination.origin() {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        if relay.protection != RelayProtection::ObliviousConditional
            && disclosure.is_none_or(|permit| &permit.origin != destination.origin())
        {
            return Err(Error::new(ErrorKind::DirectFetchDisclosureRequired));
        }
        let encapsulated = EncapsulatedRequest::create(config, destination, purpose, now)?;
        let response =
            post_ohttp(self, relay.destination.clone(), &encapsulated.body, limits).await?;
        encapsulated.decapsulate(&response, limits)
    }
    pub async fn direct_fetch(
        &self,
        destination: Destination,
        limits: Limits,
        disclosure: Option<&DirectFetchPermit>,
    ) -> Result<HttpResponse> {
        if disclosure.is_none_or(|permit| &permit.origin != destination.origin()) {
            return Err(Error::new(ErrorKind::DirectFetchDisclosureRequired));
        }
        self.fetch(destination, limits).await
    }
}
pub struct DirectFetchNotice {
    origin: Origin,
}
pub struct DirectFetchPermit {
    origin: Origin,
}
impl DirectFetchNotice {
    pub fn new(origin: Origin) -> Self {
        Self { origin }
    }
    pub fn text(&self) -> &'static str {
        DIRECT_FETCH_DISCLOSURE
    }
    /// The native UI/CLI calls this only after displaying `text` to the fetcher.
    pub fn displayed(self) -> DirectFetchPermit {
        DirectFetchPermit {
            origin: self.origin,
        }
    }
}
