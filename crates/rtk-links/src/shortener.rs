//! Endpoint-only shlink binding. The custodian injects the author-only key and sends through
//! rtk-net. Mutation calls require the existing delivery machine's journaled PB3 transition.
use crate::{Error, LinkVerb, Result, machine::Declaration, urls::PublicLinkUrl};
use rtk_crypto::{EffectKey, args_commitment};
use rtk_delivery::effect::{
    CallPermit, EffectChecks, EffectClassification, EffectDeclaration, EffectMachine,
};
use rtk_net::{HttpRequest, HttpResponse, Network, Origin, SendProgress};
use rtk_types::{
    DurationMs, E3Stance, EffectClass, EffectId, HasOutcome, Outcome, PrincipalId, SecretHandle,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::future::Future;
use zeroize::Zeroizing;

/// Evidence produced only by the five server-side probes, for this origin and owner key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsolationConformance {
    version: String,
    origin: Origin,
    owner_key: rtk_types::SecretHandleId,
    owner: PrincipalId,
}
impl IsolationConformance {
    pub fn version(&self) -> &str {
        &self.version
    }
}
pub enum Hosting {
    OwnInstance,
    SharedOperator(IsolationConformance),
}

/// The exact bound adapter invocation. Contains no API key value. Only this origin's shlink
/// REST path is reachable; the custodian also checks the handle's bound-use policy.
pub struct BoundRequest {
    pub request: HttpRequest,
    pub permit: Option<CallPermit>,
}
pub trait ShlinkCustodian: Sync {
    /// Inject X-Api-Key from `key` without returning it, and send with `network.send` and C1
    /// limits. Never log headers. Non-GET calls require the supplied journaled permit.
    fn send(
        &self,
        network: &Network,
        key: &SecretHandle,
        request: BoundRequest,
        progress: SendProgress,
    ) -> impl Future<Output = Result<HttpResponse>> + Send;
}
pub struct EndpointShlink<C> {
    origin: Origin,
    key: SecretHandle,
    owner: PrincipalId,
    custodian: C,
    lookup: bool,
    retention: DurationMs,
    conformance: Option<IsolationConformance>,
}
impl<C: ShlinkCustodian> EndpointShlink<C> {
    pub fn attach(
        origin: Origin,
        key: SecretHandle,
        owner: PrincipalId,
        custodian: C,
        hosting: Hosting,
        lookup: bool,
        retention: DurationMs,
    ) -> Result<Self> {
        let conformance = match hosting {
            Hosting::OwnInstance => None,
            Hosting::SharedOperator(proof)
                if proof.origin == origin
                    && proof.owner_key == key.id()
                    && proof.owner == owner =>
            {
                Some(proof)
            }
            _ => return Err(Error::denied()),
        };
        crate::urls::require_https(&origin)?;
        Ok(Self {
            origin,
            key,
            owner,
            custodian,
            lookup,
            retention,
            conformance,
        })
    }
    pub fn classification(&self) -> Result<EffectClassification> {
        rtk_delivery::effect::classify_operation(Some(EffectDeclaration {
            class: Some(EffectClass::E2),
            stance: E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            internal_transaction_dedup_fence: false,
            synchronous_durability: false,
            durable_external_keys: true,
            external_lookup: self.lookup,
            external_retention: self.retention,
            retry_horizon: DurationMs::from_days(1),
            redrive_horizon: DurationMs::from_days(7),
            clock_skew: DurationMs::from_mins(5),
        }))
        .map_err(|e| Error::new(e.outcome(), "shortener effect class"))
    }
    pub fn prepare(
        &self,
        declaration: &Declaration,
        long: &PublicLinkUrl,
        effect: EffectId,
        max_visits: u32,
    ) -> Result<ShortenCommand> {
        if declaration.creator != self.owner
            || declaration.link != long.id()
            || matches!(declaration.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
            || max_visits == 0
            || declaration.shortener.as_deref() != Some(self.origin.as_str())
        {
            return Err(Error::denied());
        }
        Ok(ShortenCommand {
            origin: self.origin.as_str().into(),
            owner: self.owner,
            effect,
            long_url: long.as_str().into(),
            expiry: declaration.expiry,
            max_visits,
            slug: slug(effect),
        })
    }
    pub async fn create(
        &self,
        network: &Network,
        command: &ShortenCommand,
        effect: EffectCall<'_>,
    ) -> Result<ShortUrl> {
        if command.expiry <= effect.now {
            return Err(Error::hidden());
        }
        self.check_command(command)?;
        if effect
            .machine
            .record()
            .is_none_or(|r| r.statement.effect_id != command.effect)
        {
            return Err(Error::new(
                Outcome::JournalUnavailable,
                "shortener effect binding",
            ));
        }
        let until = expiry_text(command.expiry)?;
        let body=serde_json::to_vec(&serde_json::json!({"longUrl":command.long_url,"customSlug":command.slug,"validUntil":until,"maxVisits":command.max_visits,"tags":["ratatoskr"],"findIfExists":false,"crawlable":false,"forwardQuery":false})).map_err(|_|Error::malformed())?;
        let permit = effect.start(
            "shortener.create",
            command,
            &self.origin,
            self.classification()?.class(),
        )?;
        self.check_version(network).await?;
        let response = self
            .call(
                network,
                http::Method::POST,
                "/rest/v3/short-urls",
                body,
                Some(permit),
            )
            .await?;
        let conflict = response.status.as_u16() == 409
            || (response.status == http::StatusCode::BAD_REQUEST
                && serde_json::from_slice::<Problem>(&response.body)
                    .is_ok_and(|p| p.kind == "https://shlink.io/api/error/non-unique-slug"));
        if conflict && self.lookup {
            return self.lookup(network, command).await?.ok_or_else(|| {
                Error::new(
                    Outcome::OutcomeUnknown { reason: None },
                    "short slug conflict",
                )
            });
        }
        if !response.status.is_success() {
            if response.status.is_server_error() || conflict {
                return Err(unknown());
            }
            return Err(Error::new(Outcome::Failed, "shlink refused create"));
        }
        parse_result(&response.body, command, &self.origin).map_err(|_| unknown())
    }
    /// E2 recovery looks up exactly the deterministic slug, never by a list/search guess.
    pub async fn lookup(
        &self,
        network: &Network,
        command: &ShortenCommand,
    ) -> Result<Option<ShortUrl>> {
        self.check_command(command)?;
        if !self.lookup {
            return Err(Error::new(
                Outcome::OutcomeUnknown { reason: None },
                "shortener lookup unavailable",
            ));
        }
        self.check_version(network).await?;
        let response = self
            .call(
                network,
                http::Method::GET,
                &format!("/rest/v3/short-urls/{}", command.slug),
                Vec::new(),
                None,
            )
            .await?;
        if response.status.as_u16() == 404 {
            return Ok(None);
        }
        if !response.status.is_success() {
            return Err(Error::new(
                Outcome::OutcomeUnknown { reason: None },
                "shortener lookup failed",
            ));
        }
        Ok(Some(parse_result(&response.body, command, &self.origin)?))
    }
    /// Best-effort cleanup follows authoritative broker revocation. Its failure cannot undo
    /// that revocation. Ambiguous errors stay outcome-unknown; the runner owns retries.
    pub async fn delete(
        &self,
        network: &Network,
        url: &ShortUrl,
        effect: EffectCall<'_>,
    ) -> Result<()> {
        if url.origin != self.origin || url.owner != self.owner {
            return Err(Error::denied());
        }
        let permit = effect.start(
            "shortener.delete",
            &url.url,
            &self.origin,
            self.classification()?.class(),
        )?;
        self.check_version(network).await?;
        let response = self
            .call(
                network,
                http::Method::DELETE,
                &format!("/rest/v3/short-urls/{}", url.slug),
                Vec::new(),
                Some(permit),
            )
            .await?;
        if response.status.is_success() || response.status.as_u16() == 404 {
            Ok(())
        } else {
            if response.status.is_server_error() {
                return Err(unknown());
            }
            Err(Error::new(Outcome::Failed, "shlink refused cleanup"))
        }
    }
    async fn version(&self, network: &Network) -> Result<String> {
        let response = self
            .call(network, http::Method::GET, "/rest/health", vec![], None)
            .await?;
        let value: serde_json::Value =
            serde_json::from_slice(&response.body).map_err(|_| Error::malformed())?;
        if !response.status.is_success() {
            return Err(Error::denied());
        }
        value
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .map(str::to_owned)
            .ok_or_else(Error::denied)
    }
    async fn check_version(&self, network: &Network) -> Result<()> {
        if let Some(proof) = &self.conformance
            && self.version(network).await? != proof.version
        {
            return Err(Error::denied());
        }
        Ok(())
    }
    /// Use a disposable URL created by this owner and a distinct principal's author-only key.
    /// Probe mutations are journaled effects too. A shared instance is enabled only after
    /// every probe succeeds, and a server version change invalidates the result.
    /// Supply a fresh operator-owned file path for each run. The listing is an audit
    /// record, never an importable authorization. Restarting requires fresh probes.
    pub async fn qualify_shared<D: ShlinkCustodian>(
        &self,
        listing: &std::path::Path,
        network: &Network,
        other: &EndpointShlink<D>,
        command: &ShortenCommand,
        edit: EffectCall<'_>,
        delete: EffectCall<'_>,
    ) -> Result<IsolationConformance> {
        use tokio::io::AsyncWriteExt;
        let unavailable =
            |_| Error::new(Outcome::JournalUnavailable, "shlink qualification record");
        let mut file = tokio::fs::File::create_new(listing)
            .await
            .map_err(unavailable)?;
        let version = self.version(network).await;
        let result = match &version {
            Ok(version) => {
                self.probe_isolation(network, other, command, edit, delete, version)
                    .await
            }
            Err(_) => Err(Error::denied()),
        };
        let record = serde_json::json!({
            "origin": self.origin.as_str(),
            "version": version.as_ref().ok(),
            "hosting": if result.is_ok() { "shared-operator" } else { "personal-only" },
            "passed": result.is_ok(),
        });
        file.write_all(record.to_string().as_bytes())
            .await
            .map_err(unavailable)?;
        file.sync_all().await.map_err(unavailable)?;
        version?;
        result
    }

    async fn probe_isolation<D: ShlinkCustodian>(
        &self,
        network: &Network,
        other: &EndpointShlink<D>,
        command: &ShortenCommand,
        edit: EffectCall<'_>,
        delete: EffectCall<'_>,
        version: &str,
    ) -> Result<IsolationConformance> {
        if self.origin != other.origin
            || self.key.id() == other.key.id()
            || self.owner == other.owner
        {
            return Err(Error::denied());
        }
        self.check_command(command)?;
        if self.lookup(network, command).await?.is_none() {
            return Err(Error::denied());
        }
        let path = format!("/rest/v3/short-urls/{}", command.slug);
        let denied = |r: &HttpResponse| matches!(r.status.as_u16(), 401 | 403 | 404);
        for path in [&path, &format!("{path}/visits")] {
            if !denied(
                &other
                    .call(network, http::Method::GET, path, vec![], None)
                    .await?,
            ) {
                return Err(Error::denied());
            }
        }
        let list = other
            .call(
                network,
                http::Method::GET,
                &format!("/rest/v3/short-urls?searchTerm={}", command.slug),
                vec![],
                None,
            )
            .await?;
        if !list.status.is_success() {
            return Err(Error::denied());
        }
        {
            let value: serde_json::Value =
                serde_json::from_slice(&list.body).map_err(|_| Error::malformed())?;
            let rows = value
                .pointer("/shortUrls/data")
                .and_then(|v| v.as_array())
                .ok_or_else(Error::denied)?;
            if !list.status.is_success() || !rows.is_empty() {
                return Err(Error::denied());
            }
        }
        let permit = edit.start(
            "shortener.probe-edit",
            &command.slug,
            &self.origin,
            other.classification()?.class(),
        )?;
        let edit_body = serde_json::to_vec(&serde_json::json!({"longUrl": command.long_url}))
            .map_err(|_| Error::malformed())?;
        if !denied(
            &other
                .call(network, http::Method::PATCH, &path, edit_body, Some(permit))
                .await?,
        ) {
            return Err(Error::denied());
        }
        let permit = delete.start(
            "shortener.probe-delete",
            &command.slug,
            &self.origin,
            other.classification()?.class(),
        )?;
        if !denied(
            &other
                .call(network, http::Method::DELETE, &path, vec![], Some(permit))
                .await?,
        ) || self.lookup(network, command).await?.is_none()
            || self.version(network).await? != version
        {
            return Err(Error::denied());
        }
        Ok(IsolationConformance {
            version: version.to_owned(),
            origin: self.origin.clone(),
            owner_key: self.key.id(),
            owner: self.owner,
        })
    }
    fn check_command(&self, command: &ShortenCommand) -> Result<()> {
        if command.owner != self.owner
            || command.origin != self.origin.as_str()
            || command.slug != slug(command.effect)
            || command.max_visits == 0
        {
            return Err(Error::denied());
        }
        PublicLinkUrl::parse(&command.long_url)?;
        Ok(())
    }
    async fn call(
        &self,
        network: &Network,
        method: http::Method,
        path: &str,
        body: Vec<u8>,
        permit: Option<CallPermit>,
    ) -> Result<HttpResponse> {
        let destination = rtk_net::Destination::parse(&format!("{}{path}", self.origin.as_str()))?;
        let mut request = HttpRequest::new(method, destination, Zeroizing::new(body));
        request.headers.insert(
            "content-type",
            http::HeaderValue::from_static("application/json"),
        );
        let progress = SendProgress::default();
        let result = self
            .custodian
            .send(
                network,
                &self.key,
                BoundRequest { request, permit },
                progress.clone(),
            )
            .await;
        match result {
            Err(_) if progress.first_byte_written() => Err(Error::new(
                Outcome::OutcomeUnknown { reason: None },
                "shortener response unknown",
            )),
            other => other,
        }
    }
}
/// No public constructor for a short URL from an unvalidated server response.
pub struct ShortUrl {
    origin: Origin,
    slug: String,
    url: String,
    owner: PrincipalId,
}
impl ShortUrl {
    pub fn as_str(&self) -> &str {
        &self.url
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct ShortenCommand {
    origin: String,
    owner: PrincipalId,
    effect: EffectId,
    long_url: String,
    expiry: Timestamp,
    max_visits: u32,
    slug: String,
}
impl ShortenCommand {
    pub fn slug(&self) -> &str {
        &self.slug
    }
    pub fn effect_id(&self) -> EffectId {
        self.effect
    }
}
pub struct EffectCall<'a> {
    pub machine: &'a mut EffectMachine,
    pub key: &'a EffectKey,
    pub checks: &'a EffectChecks,
    pub now: Timestamp,
}
impl EffectCall<'_> {
    fn start<A: Serialize + ?Sized>(
        self,
        op: &str,
        args: &A,
        origin: &Origin,
        class: EffectClass,
    ) -> Result<CallPermit> {
        let record = self.machine.record().ok_or_else(|| {
            Error::new(
                Outcome::JournalUnavailable,
                "shortener attempt not journaled",
            )
        })?;
        if record.statement.effect_class != class {
            return Err(Error::denied());
        }
        if args_commitment(
            self.key,
            op,
            args,
            &origin.as_str(),
            &record.statement.effect_id,
        )? != record.statement.args_commitment.0
        {
            return Err(Error::denied());
        }
        self.machine
            .start_call(self.key, self.checks, self.now)
            .map_err(|e| Error::new(e.outcome(), "shortener attempt gate"))
    }
}
/// The alias a custodian-held shlink binding derives from the journaled external key of one
/// effect (§10.6): a retry of the same effect asks for the same alias, and no other effect can.
/// The endpoint checks that a released short URL ends in exactly this alias.
pub fn custody_alias(ext_key: &rtk_proto::ExtKey) -> String {
    let mut bytes = b"ratatoskr.shlink.custody-alias/1".to_vec();
    bytes.extend_from_slice(&ext_key.0);
    data_encoding::BASE32_NOPAD
        .encode(&rtk_crypto::sha256(&bytes))
        .to_ascii_lowercase()
}
pub fn slug(effect: EffectId) -> String {
    let mut bytes = b"ratatoskr.shlink.slug/1".to_vec();
    bytes.extend_from_slice(effect.as_bytes());
    data_encoding::BASE32_NOPAD
        .encode(&rtk_crypto::sha256(&bytes))
        .to_ascii_lowercase()
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    short_code: String,
    short_url: String,
    long_url: String,
    meta: ResponseMeta,
    has_redirect_rules: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResponseMeta {
    valid_until: String,
    max_visits: u32,
}
#[derive(Deserialize)]
struct Problem {
    #[serde(rename = "type")]
    kind: String,
}
fn parse_result(bytes: &[u8], command: &ShortenCommand, origin: &Origin) -> Result<ShortUrl> {
    if bytes.len() > 64 * 1024 {
        return Err(Error::malformed());
    }
    let response: Response = serde_json::from_slice(bytes).map_err(|_| Error::malformed())?;
    let expected = format!("{}/{}", origin.as_str(), command.slug);
    if response.short_code != command.slug
        || response.short_url != expected
        || response.long_url != command.long_url
        || response.meta.max_visits != command.max_visits
        || !expiry_matches(&response.meta.valid_until, command.expiry)?
        || response.has_redirect_rules
    {
        return Err(Error::denied());
    }
    Ok(ShortUrl {
        origin: origin.clone(),
        slug: command.slug.clone(),
        url: expected,
        owner: command.owner,
    })
}
fn unknown() -> Error {
    Error::new(
        Outcome::OutcomeUnknown { reason: None },
        "shortener outcome unknown",
    )
}
/// Shlink's second-precision validity. Rounding down never extends the broker's expiry.
/// The bound custody adapter uses the same representation as the endpoint adapter.
pub fn expiry_text(at: Timestamp) -> Result<String> {
    // shlink represents validity with second precision. Round down; the broker still
    // enforces the exact millisecond expiry and the shortener never outlives that limit.
    time::OffsetDateTime::from_unix_timestamp(
        i64::try_from(at.as_millis() / 1000).map_err(|_| Error::malformed())?,
    )
    .map_err(|_| Error::malformed())?
    .format(&time::format_description::well_known::Rfc3339)
    .map_err(|_| Error::malformed())
}

/// Compare a Shlink validity timestamp with the exact link expiry rounded down to seconds.
/// Different RFC 3339 offsets are accepted only when they represent the same instant;
/// fractional seconds cannot silently extend the lifetime.
pub fn expiry_matches(value: &str, expiry: Timestamp) -> Result<bool> {
    if value.len() > 64 {
        return Err(Error::malformed());
    }
    let at = time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .map_err(|_| Error::malformed())?;
    Ok(at.nanosecond() == 0
        && u64::try_from(at.unix_timestamp()).ok() == Some(expiry.as_millis() / 1000))
}
