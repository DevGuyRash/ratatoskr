//! PRD §4.9 and §5: ACME through instant-acme's adopted protocol implementation and `Network`'s
//! validated transport. No default ACME connector is enabled. The assembler persists
//! account credentials, provisions challenges, and schedules bounded renewal attempts.
use crate::{
    Destination, HttpRequest, Limits, Network, SendProgress,
    error::{Error, ErrorKind, Result},
    tls::{self, TlsIdentity},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rtk_env::Clock;
use rtk_types::{DurationMs, HasOutcome, Outcome, Timestamp};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{future::Future, pin::Pin, sync::Arc};
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

#[derive(Clone)]
struct AcmeTransport(Network);
impl instant_acme::HttpClient for AcmeTransport {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<BytesResponse, instant_acme::Error>> + Send>>
    {
        let network = self.0.clone();
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let body = body
                .collect()
                .await
                .map_err(|err| instant_acme::Error::Other(Box::new(err)))?
                .to_bytes();
            let destination =
                Destination::parse(&parts.uri.to_string()).map_err(acme_transport_error)?;
            let mut request =
                HttpRequest::new(parts.method, destination, Zeroizing::new(body.to_vec()));
            request.headers = parts.headers;
            let response = network
                .send(request, Limits::default(), SendProgress::default())
                .await
                .map_err(acme_transport_error)?;
            let mut outgoing = http::Response::new(Full::new(Bytes::from_owner(response.body)));
            *outgoing.status_mut() = response.status;
            *outgoing.headers_mut() = response.headers;
            Ok(outgoing.into())
        })
    }
}
fn acme_transport_error(error: Error) -> instant_acme::Error {
    instant_acme::Error::Other(Box::new(error))
}
fn acme_error(error: instant_acme::Error) -> Error {
    if let instant_acme::Error::Other(error) = error
        && let Ok(error) = error.downcast::<Error>()
    {
        return *error;
    }
    // Malformed CA protocol replies can follow successful account/order mutation.
    // The adopted protocol cannot prove the absence of a call for other errors.
    let mut error = Error::new(ErrorKind::Acme);
    error.first_byte_written = true;
    error
}

/// ACME account keys never implement Debug/Display/Serialize in this API.
/// Save the returned zeroizing credential bytes in the assembly's encrypted key store.
pub struct AcmeAccount(Account);
/// Serialized account keys, held only for encrypted key-store import/export.
///
/// ```compile_fail
/// fn log_keys(keys: &rtk_net::acme::AcmeCredentials) { println!("{keys:?}"); }
/// ```
pub struct AcmeCredentials(Zeroizing<Vec<u8>>);
impl AcmeCredentials {
    pub fn from_storage(bytes: Zeroizing<Vec<u8>>) -> Result<Self> {
        if bytes.len() > 64 * 1024 {
            return Err(Error::new(ErrorKind::Acme));
        }
        Ok(Self(bytes))
    }
    /// Supply only to the encrypted key store, never configuration/logging.
    pub fn as_bytes_for_storage(&self) -> &[u8] {
        &self.0
    }
}
impl AcmeAccount {
    pub async fn create(
        network: Network,
        directory: Destination,
        contacts: &[&str],
        accept_terms: bool,
    ) -> Result<(Self, AcmeCredentials)> {
        let (account, credentials) = Account::builder_with_http(Box::new(AcmeTransport(network)))
            .create(
                &NewAccount {
                    contact: contacts,
                    terms_of_service_agreed: accept_terms,
                    only_return_existing: false,
                },
                directory.url().to_owned(),
                None,
            )
            .await
            .map_err(acme_error)?;
        let saved = Zeroizing::new(
            serde_json::to_vec(&credentials).map_err(|_| Error::new(ErrorKind::Acme))?,
        );
        Ok((Self(account), AcmeCredentials(saved)))
    }
    pub async fn restore(network: Network, credentials: &AcmeCredentials) -> Result<Self> {
        let credentials: AccountCredentials =
            serde_json::from_slice(credentials.as_bytes_for_storage())
                .map_err(|_| Error::new(ErrorKind::Acme))?;
        Account::builder_with_http(Box::new(AcmeTransport(network)))
            .from_credentials(credentials)
            .await
            .map(Self)
            .map_err(acme_error)
    }
    pub async fn order(&self, domains: &[String]) -> Result<AcmeOrder> {
        if domains.is_empty() || domains.len() > 100 {
            return Err(Error::new(ErrorKind::Acme));
        }
        for name in domains {
            let destination = Destination::parse(&format!("https://{name}/"))?;
            if destination.host() != name || destination.host().parse::<std::net::IpAddr>().is_ok()
            {
                return Err(Error::new(ErrorKind::InvalidDestination));
            }
        }
        let identifiers: Vec<_> = domains.iter().cloned().map(Identifier::Dns).collect();
        self.0
            .new_order(&NewOrder::new(&identifiers))
            .await
            .map(AcmeOrder)
            .map_err(acme_error)
    }
    /// Resume an order persisted before a crash, without creating a second order.
    pub async fn resume_order(&self, url: Destination) -> Result<AcmeOrder> {
        self.0
            .order(url.url().to_owned())
            .await
            .map(AcmeOrder)
            .map_err(acme_error)
    }
}

/// Public challenge material, to be provisioned by the operator's HTTP/DNS edge.
pub struct AcmeChallenge {
    pub identifier: String,
    pub token: String,
    pub key_authorization: String,
    pub dns_value: String,
}
pub struct AcmeOrder(Order);
impl AcmeOrder {
    pub fn url(&self) -> &str {
        self.0.url()
    }
    pub async fn challenges(&mut self, kind: ChallengeType) -> Result<Vec<AcmeChallenge>> {
        let mut output = Vec::new();
        let mut reused_authorization = false;
        let mut authorizations = self.0.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.map_err(acme_error)?;
            match authorization.status {
                AuthorizationStatus::Valid => {
                    reused_authorization = true;
                    continue;
                }
                AuthorizationStatus::Pending => {}
                _ => return Err(Error::new(ErrorKind::Acme)),
            }
            let Some(challenge) = authorization.challenge(kind.clone()) else {
                return Err(Error::new(ErrorKind::Acme));
            };
            let key = challenge.key_authorization();
            output.push(AcmeChallenge {
                identifier: challenge.identifier().to_string(),
                token: challenge.token.clone(),
                key_authorization: key.as_str().to_owned(),
                dns_value: key.dns_value(),
            });
        }
        if output.is_empty() && !reused_authorization {
            return Err(Error::new(ErrorKind::Acme));
        }
        Ok(output)
    }
    /// Call only after provisioning this exact challenge. No implicit DNS writes.
    pub async fn challenge_ready(&mut self, identifier: &str, kind: ChallengeType) -> Result<()> {
        let mut authorizations = self.0.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.map_err(acme_error)?;
            if let Some(mut challenge) = authorization.challenge(kind.clone())
                && challenge.identifier().to_string() == identifier
            {
                return challenge.set_ready().await.map_err(acme_error);
            }
        }
        Err(Error::new(ErrorKind::Acme))
    }
    /// A single refresh; the owner controls scheduling, deadlines and cancellation.
    pub async fn status(&mut self) -> Result<OrderStatus> {
        self.0
            .refresh()
            .await
            .map(|state| state.status)
            .map_err(acme_error)
    }
    pub async fn finalize_csr(&mut self, csr_der: &[u8]) -> Result<()> {
        if csr_der.len() > 64 * 1024 {
            return Err(Error::new(ErrorKind::Acme));
        }
        self.0.finalize_csr(csr_der).await.map_err(acme_error)
    }
    pub async fn certificate_pem(&mut self) -> Result<Option<String>> {
        self.0.certificate().await.map_err(acme_error)
    }
}

/// Pure, injected-time renewal rule: start when one third of lifetime remains.
pub fn renewal_due(not_before: Timestamp, not_after: Timestamp, now: Timestamp) -> Result<bool> {
    let lifetime = not_after
        .checked_since(not_before)
        .filter(|duration| duration.as_millis() > 0)
        .ok_or_else(|| Error::new(ErrorKind::InvalidTlsConfiguration))?;
    let threshold = not_after.as_millis() - lifetime.as_millis() / 3;
    Ok(now.as_millis() >= threshold)
}

/// Observable renewal alert; the PRD names no additional Outcome string for it.
#[derive(Clone, Debug, thiserror::Error)]
#[error("certificate renewal failed")]
pub struct RenewalFailure {
    pub serving_current_until: Option<Timestamp>,
}
impl HasOutcome for RenewalFailure {
    fn outcome(&self) -> Outcome {
        Outcome::Failed
    }
}

/// Last valid configuration survives a renewal failure. Ask for `current` at each
/// accept; expired certificates are never returned. Replacing is atomic to the owner.
#[derive(Clone)]
pub struct CertificateLifecycle {
    state: Arc<std::sync::RwLock<Option<CertificateState>>>,
    client_roots: Option<tls::TrustRoots>,
    clock: Arc<dyn Clock>,
}
struct CertificateState {
    config: Arc<rustls::ServerConfig>,
    not_before: Timestamp,
    not_after: Timestamp,
}
impl CertificateLifecycle {
    pub(crate) fn expires_at(&self) -> Result<Option<Timestamp>> {
        self.state
            .read()
            .map(|s| s.as_ref().map(|s| s.not_after))
            .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))
    }
    pub(crate) fn client_roots(&self) -> Option<tls::TrustRoots> {
        self.client_roots.clone()
    }
    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        self.clock.clone()
    }
    pub fn new(identity: &TlsIdentity, clock: Arc<dyn Clock>) -> Result<Self> {
        Self::with_client_roots(identity, None, clock)
    }
    pub fn with_client_roots(
        identity: &TlsIdentity,
        client_roots: Option<tls::TrustRoots>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let (not_before, not_after) = validity(identity)?;
        if clock.now() < not_before || clock.now() >= not_after {
            return Err(Error::new(ErrorKind::InvalidTlsConfiguration));
        }
        Self::pending(Some(identity), client_roots, clock)
    }
    /// ACME may start with no usable leaf; current() withholds handshakes until issuance.
    pub(crate) fn pending(
        identity: Option<&TlsIdentity>,
        client_roots: Option<tls::TrustRoots>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let state = identity
            .map(|identity| {
                let (not_before, not_after) = validity(identity)?;
                if not_before >= not_after {
                    return Err(Error::new(ErrorKind::InvalidTlsConfiguration));
                }
                let config = tls::server_config(identity, client_roots.clone(), clock.clone())?;
                Ok(CertificateState {
                    config,
                    not_before,
                    not_after,
                })
            })
            .transpose()?;
        Ok(Self {
            state: Arc::new(std::sync::RwLock::new(state)),
            client_roots,
            clock,
        })
    }
    pub fn due(&self) -> bool {
        self.state.read().map_or(true, |s| {
            s.as_ref().is_none_or(|s| {
                renewal_due(s.not_before, s.not_after, self.clock.now()).unwrap_or(true)
            })
        })
    }
    /// Wake within a minute even after a wall-clock correction or suspend.
    pub fn next_check(&self) -> std::time::Duration {
        let ms = self
            .state
            .read()
            .ok()
            .and_then(|s| {
                s.as_ref().map(|s| {
                    let lifetime = s
                        .not_after
                        .as_millis()
                        .saturating_sub(s.not_before.as_millis());
                    let due = s.not_after.as_millis().saturating_sub(lifetime / 3);
                    due.saturating_sub(self.clock.now().as_millis())
                })
            })
            .unwrap_or(0);
        std::time::Duration::from_millis(ms.min(60_000))
    }
    pub fn current(&self) -> Option<Arc<rustls::ServerConfig>> {
        let guard = self.state.read().ok()?;
        let s = guard.as_ref()?;
        let now = self.clock.now();
        (now >= s.not_before && now < s.not_after).then(|| s.config.clone())
    }
    pub fn renewal_failed(&self) -> RenewalFailure {
        RenewalFailure {
            serving_current_until: self.state.read().ok().and_then(|s| {
                let s = s.as_ref()?;
                let now = self.clock.now();
                (now >= s.not_before && now < s.not_after).then_some(s.not_after)
            }),
        }
    }
    pub fn install(&mut self, identity: &TlsIdentity) -> std::result::Result<(), RenewalFailure> {
        let next = Self::with_client_roots(identity, self.client_roots.clone(), self.clock.clone())
            .map_err(|_| self.renewal_failed())?;
        let guard = next.state.read().map_err(|_| self.renewal_failed())?;
        let next = guard.as_ref().ok_or_else(|| self.renewal_failed())?;
        let alert = self.renewal_failed();
        let mut state = self.state.write().map_err(|_| alert.clone())?;
        if state
            .as_ref()
            .is_some_and(|s| next.not_after <= s.not_after)
        {
            return Err(alert);
        }
        *state = Some(CertificateState {
            config: next.config.clone(),
            not_before: next.not_before,
            not_after: next.not_after,
        });
        Ok(())
    }
    /// Complete one provisioned order and install its matching certificate. The
    /// assembler schedules this at `due()`, persists the account/order/key first,
    /// and provisions/marks challenges ready. No task or retry survives cancellation.
    /// Failure leaves the current certificate installed and returns the renewal alert.
    pub async fn renew(
        &mut self,
        order: &mut AcmeOrder,
        csr_der: &[u8],
        key: Zeroizing<Vec<u8>>,
        budget: DurationMs,
    ) -> std::result::Result<(), RenewalFailure> {
        let identity = order
            .finish(csr_der, key, budget)
            .await
            .map_err(|_| self.renewal_failed())?;
        self.install(&identity)
    }
}
impl AcmeOrder {
    /// Finish one order under an absolute deadline, retaining its persisted key on retry.
    pub async fn finish(
        &mut self,
        csr_der: &[u8],
        key: Zeroizing<Vec<u8>>,
        budget: DurationMs,
    ) -> Result<TlsIdentity> {
        let duration = std::time::Duration::from_millis(budget.as_millis());
        let deadline = tokio::time::Instant::now()
            .checked_add(duration)
            .filter(|_| budget != DurationMs::ZERO)
            .ok_or_else(|| Error::new(ErrorKind::Deadline))?;
        let operation = async {
            let retry = RetryPolicy::default().timeout(duration);
            let status = match self.status().await? {
                OrderStatus::Pending => self.0.poll_ready(&retry).await.map_err(acme_error)?,
                status => status,
            };
            match status {
                OrderStatus::Ready => self.finalize_csr(csr_der).await?,
                OrderStatus::Processing | OrderStatus::Valid => {}
                _ => return Err(Error::new(ErrorKind::Acme)),
            }
            let pem = match self.certificate_pem().await? {
                Some(pem) => pem,
                None => self.0.poll_certificate(&retry).await.map_err(acme_error)?,
            };
            let chain = CertificateDer::pem_slice_iter(pem.as_bytes())
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
            TlsIdentity::from_pkcs8(chain, key)
        };
        tokio::time::timeout_at(deadline, operation)
            .await
            .map_err(|_| Error::new(ErrorKind::Deadline))?
    }
}

pub(crate) fn validity(identity: &TlsIdentity) -> Result<(Timestamp, Timestamp)> {
    let der = identity
        .certificates()
        .first()
        .ok_or_else(|| Error::new(ErrorKind::InvalidTlsConfiguration))?;
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
    let to_time = |seconds: i64| {
        u64::try_from(seconds)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1000))
            .map(Timestamp::from_millis)
            .ok_or_else(|| Error::new(ErrorKind::InvalidTlsConfiguration))
    };
    Ok((
        to_time(cert.validity().not_before.timestamp())?,
        to_time(cert.validity().not_after.timestamp())?,
    ))
}
