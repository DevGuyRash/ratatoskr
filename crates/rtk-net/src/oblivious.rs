//! RFC 9458 encapsulation and a header-free relay, with §25 A4 client selection.
//! The assembler supplies signed relay records and gateway statements after verifying
//! their release/org trust and after `rtk-kt` has verified the
//! operator signature, inclusion, witness quorum and head. This crate independently
//! enforces freshness, advance publication, one key per day, and suspension.
use crate::{
    Destination, HttpRequest, HttpResponse, Limits, Network, Origin, Protocol, SendProgress,
    error::{Error, ErrorKind, Result},
};
use ohttp::{
    ClientRequest, ClientResponse, KeyConfig, Server, ServerResponse, SymmetricSuite,
    hpke::{Aead, Kdf, Kem},
};
use rtk_types::{DurationMs, OperatingParty, Timestamp, defaults};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Cursor;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

const MAX_ENCAPSULATED: usize = 1024 * 1024;
/// Transport response ceiling, above the native link-box bound; callers retain their
/// own smaller response limit. Requests keep their independent 1 MiB safety cap.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_ENCAPSULATED_RESPONSE: usize = MAX_RESPONSE_BYTES + 1024;
const MAX_CONFIG: usize = 4096;
/// Fixed safety bound for authenticated native relay lists.
pub const MAX_RELAYS: usize = 128;
pub use crate::fetch::{DIRECT_FETCH_DISCLOSURE, DirectFetchNotice, DirectFetchPermit};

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

#[derive(Clone)]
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
            (Some(a), Some(b), Some(c), Some(d)) => a != c && a != d && b != c && b != d,
            _ => false,
        }
    }
}
/// Local projection of an authenticated relay record. This is not a wire record.
pub struct RelayRecord {
    pub destination: Destination,
    pub identity: OperatorIdentity,
    pub registered_gateway: Origin,
}

/// Relay records authenticated by the release-channel/org verifier in the assembler.
/// Signature and canonical-wire verification belong to rtk-kt/rtk-crypto, not a
/// second encoding in this crate. Never construct this from self-asserted network JSON.
pub struct VerifiedRelayList {
    expires: Timestamp,
    relays: Vec<RelayRecord>,
    source: RelaySource,
}
impl VerifiedRelayList {
    /// The caller must first authenticate the signed release/org statement, then
    /// project its verified records here. Like WitnessedGatewayStatement, this is
    /// a trusted assembly input; no flag can turn an unverified statement into one.
    pub fn from_verified_statement(
        source: RelaySource,
        expires: Timestamp,
        relays: Vec<RelayRecord>,
    ) -> Result<Self> {
        if relays.len() > MAX_RELAYS
            || relays
                .iter()
                .any(|relay| relay.destination.protocol() != Protocol::Https)
        {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        Ok(Self {
            expires,
            relays,
            source,
        })
    }
    /// Select the relay endpoint registered for the accepted gateway origin.
    /// Callers never use a broker-supplied relay URL here.
    pub fn select(
        &self,
        index: usize,
        target: &Origin,
        host: &OperatorIdentity,
        now: Timestamp,
    ) -> Result<SelectedRelay> {
        if now >= self.expires {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        let relay = self
            .relays
            .get(index)
            .ok_or_else(|| Error::new(ErrorKind::RelayNotAllowed))?;
        if &relay.registered_gateway != target {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        Ok(SelectedRelay {
            destination: relay.destination.clone(),
            target: target.clone(),
            protection: if relay.identity.separate_from(host) {
                RelayProtection::ObliviousConditional
            } else {
                RelayProtection::DirectFetchEquivalent
            },
            expires: self.expires,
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
    /// `target` is the gateway origin this relay endpoint forwards to.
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
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayCheckpoint {
    broker: String,
    day: Option<u64>,
    digest: Option<[u8; 32]>,
    suspended: bool,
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
    /// Persist after every observation, including refusals. Endpoint storage must
    /// commit this record before using an accepted config; otherwise a restart could
    /// forget a same-day conflict. This is local state, not a core wire record.
    pub fn checkpoint(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&GatewayCheckpoint {
            broker: self.broker.as_str().to_owned(),
            day: self.day.map(|day| day.0),
            digest: self.digest,
            suspended: self.suspended,
        })
        .map_err(|_| Error::new(ErrorKind::InvalidOhttp))
    }
    pub fn restore(broker: Origin, checkpoint: &[u8]) -> Result<Self> {
        if checkpoint.len() > 4096 {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        let state: GatewayCheckpoint =
            serde_json::from_slice(checkpoint).map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        if state.broker != broker.as_str()
            || state.day.is_some_and(|day| day > u64::MAX / 86_400_000)
            || state.day.is_none() && (state.digest.is_some() || state.suspended)
        {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        Ok(Self {
            broker,
            day: state.day.map(UtcDay),
            digest: state.digest,
            suspended: state.suspended,
            usable: Arc::new(AtomicBool::new(!state.suspended)),
        })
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
        if statement.revoked || statement.configurations.len() > 1 {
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
            .ok_or_else(|| Error::new(ErrorKind::GatewayConfigStale))?;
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
        let decoded =
            KeyConfig::decode(&encoded).map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        let canonical = decoded
            .encode()
            .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        if canonical != encoded {
            return Err(Error::new(ErrorKind::InvalidOhttp));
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

pub struct EncapsulatedRequest {
    pub body: Vec<u8>,
    response: ClientResponse,
}
impl EncapsulatedRequest {
    pub fn create(
        config: &AcceptedGatewayConfig,
        destination: &Destination,
        now: Timestamp,
    ) -> Result<Self> {
        let request = HttpRequest::new(
            http::Method::GET,
            destination.clone(),
            Zeroizing::new(Vec::new()),
        );
        Self::create_request(config, &request, now)
    }
    pub fn create_request(
        config: &AcceptedGatewayConfig,
        request: &HttpRequest,
        now: Timestamp,
    ) -> Result<Self> {
        let destination = &request.destination;
        config.check(now)?;
        if destination.protocol() != Protocol::Https || destination.origin() != &config.broker {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        let mut path = destination.url.path().to_owned();
        if let Some(query) = destination.url.query() {
            path.push('?');
            path.push_str(query);
        }
        let mut message = bhttp::Message::request(
            request.method.as_str().as_bytes().to_vec(),
            b"https".to_vec(),
            destination.authority().as_bytes().to_vec(),
            path.into_bytes(),
        );
        if !request.headers.is_empty() || request.body.len() > MAX_ENCAPSULATED / 2 {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        message.write_content(&request.body);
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
        if response.len() > MAX_ENCAPSULATED_RESPONSE {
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
///
/// ```compile_fail
/// fn log_keys(keys: &rtk_net::oblivious::GatewaySeed) { println!("{keys:?}"); }
/// ```
pub struct GatewaySeed(Zeroizing<[u8; 32]>);
impl GatewaySeed {
    pub fn from_storage(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }
    /// Supply only to the encrypted key store, never configuration/logging.
    pub fn as_bytes_for_storage(&self) -> &[u8; 32] {
        &self.0
    }
}
pub struct Gateway {
    day: UtcDay,
    origin: Origin,
    server: Server,
    encoded: Vec<u8>,
}
impl Gateway {
    pub fn generate_seed(rng: &mut dyn rand_core::CryptoRngCore) -> Result<GatewaySeed> {
        let mut seed = Zeroizing::new([0; 32]);
        rng.try_fill_bytes(&mut *seed)
            .map_err(|_| Error::new(ErrorKind::EntropyUnavailable))?;
        Ok(GatewaySeed(seed))
    }
    pub fn new(day: UtcDay, origin: Origin, seed: GatewaySeed) -> Result<Self> {
        // Constants only: ohttp panics on unsupported/empty suites or missing private keys.
        let config = KeyConfig::derive(
            (day.0 % 256) as u8,
            Kem::X25519Sha256,
            vec![
                SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
                SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm),
            ],
            &seed.0[..],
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
        let (request, response) = self.decapsulate_request(body, now)?;
        if request.method != http::Method::GET || !request.body.is_empty() {
            return Err(Error::new(ErrorKind::InvalidOhttp));
        }
        Ok((request.destination, response))
    }
    pub fn decapsulate_public_request(
        &self,
        body: &[u8],
        now: Timestamp,
    ) -> Result<(HttpRequest, GatewayResponse)> {
        let (request, response) = self.decapsulate_request(body, now)?;
        crate::fetch::check_read(&request)?;
        Ok((request, response))
    }
    pub fn decapsulate_request(
        &self,
        body: &[u8],
        now: Timestamp,
    ) -> Result<(HttpRequest, GatewayResponse)> {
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
        if control.scheme() != Some(b"https".as_slice())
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
        let method = http::Method::from_bytes(
            control
                .method()
                .ok_or_else(|| Error::new(ErrorKind::InvalidOhttp))?,
        )
        .map_err(|_| Error::new(ErrorKind::InvalidOhttp))?;
        let request = HttpRequest::new(
            method,
            destination,
            Zeroizing::new(message.content().to_vec()),
        );
        // The legacy GET API permits a service-selected GET path. The production
        // gateway route additionally checks the named public-fetch paths.
        if request.method != http::Method::GET {
            crate::fetch::check_read(&request)?;
        }
        Ok((request, GatewayResponse(response)))
    }
}
pub struct GatewayResponse(ServerResponse);
impl GatewayResponse {
    pub fn encapsulate(self, status: http::StatusCode, body: &[u8]) -> Result<Vec<u8>> {
        if body.len() > MAX_RESPONSE_BYTES {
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
        return Err(crate::transport::request_size_error(limits));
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
                    .min(MAX_ENCAPSULATED_RESPONSE),
                ..limits
            },
            SendProgress::default(),
        )
        .await?;
    if response.status != http::StatusCode::OK {
        let mut error =
            Error::new(ErrorKind::RelayUnavailable).with_progress(response.first_byte_written);
        error.response_status = Some(response.status.as_u16());
        return Err(error);
    }
    if response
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
    pub now: Timestamp,
    pub limits: Limits,
    pub disclosure: Option<&'a DirectFetchPermit>,
}
impl Network {
    /// Header-free requests used by the named native fetch surfaces (§5).
    #[allow(clippy::too_many_arguments)] // one accepted route, request bounds and its existing CPU owner
    pub(crate) async fn oblivious_request(
        &self,
        relay: &SelectedRelay,
        config: &AcceptedGatewayConfig,
        request: &HttpRequest,
        now: Timestamp,
        limits: Limits,
        disclosure: Option<&DirectFetchPermit>,
        pool: &rtk_crypto::ComputePool,
    ) -> Result<HttpResponse> {
        crate::fetch::check_read(request)?;
        request.check(limits)?;
        if now >= relay.expires || relay.target != *config.gateway().origin() {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        if relay.protection != RelayProtection::ObliviousConditional
            && disclosure.is_none_or(|permit| &permit.origin != request.destination.origin())
        {
            return Err(Error::new(ErrorKind::DirectFetchDisclosureRequired));
        }
        let encapsulated = EncapsulatedRequest::create_request(config, request, now)?;
        let response = post_ohttp(self, relay.destination.clone(), &encapsulated.body, limits)
            .await
            .map_err(|error| {
                // This format refusal is received after this native request was written.
                // Keep the relay-forwarder API's existing malformed classification separate.
                if error.kind == ErrorKind::InvalidOhttp {
                    error.with_progress(true)
                } else {
                    error
                }
            })?;
        let failed = |error| {
            let kind = if matches!(error, rtk_crypto::PoolError::Saturated) {
                ErrorKind::Overloaded
            } else {
                ErrorKind::Transport
            };
            Error::new(kind).with_progress(true)
        };
        pool.submit(move || encapsulated.decapsulate(&response, limits))
            .map_err(failed)?
            .await
            .map_err(failed)?
            .map_err(|error| error.with_progress(true))
    }
    pub async fn oblivious_fetch(&self, fetch: ObliviousFetch<'_>) -> Result<HttpResponse> {
        let ObliviousFetch {
            relay,
            config,
            destination,
            now,
            limits,
            disclosure,
        } = fetch;
        if now >= relay.expires || relay.target != *config.gateway().origin() {
            return Err(Error::new(ErrorKind::RelayNotAllowed));
        }
        if relay.protection == RelayProtection::DirectFetchEquivalent
            && disclosure.is_none_or(|permit| &permit.origin != destination.origin())
        {
            return Err(Error::new(ErrorKind::DirectFetchDisclosureRequired));
        }
        let encapsulated = EncapsulatedRequest::create(config, destination, now)?;
        let response =
            post_ohttp(self, relay.destination.clone(), &encapsulated.body, limits).await?;
        encapsulated.decapsulate(&response, limits)
    }
    pub async fn direct_fetch(
        &self,
        destination: Destination,
        limits: Limits,
        disclosure: &DirectFetchPermit,
    ) -> Result<HttpResponse> {
        if &disclosure.origin != destination.origin() {
            return Err(Error::new(ErrorKind::DirectFetchDisclosureRequired));
        }
        self.send(
            HttpRequest::new(http::Method::GET, destination, Zeroizing::new(Vec::new())),
            limits,
            SendProgress::default(),
        )
        .await
    }
}
