//! The custodian's only outbound path: rtk-net, with the policy's pinned destination identity.
//! The custodian places the credential itself, in the one place the adapter manifest names.
use crate::adapter::{AdapterManifest, CredentialPlacement, HttpPlan};
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::protocol::{GateAnswer, UseCall};
use crate::value::SecretValue;
use rtk_env::Clock;
use rtk_net::tls::{ClientTls, SpkiPin, SpkiPins, TrustRoots};
use rtk_net::{Dns, HttpRequest, Limits, Network, NetworkPolicy, SendProgress};
use rtk_secrets::policy::Destination;
use rtk_types::HasOutcome;
use rtk_types::Outcome;
use std::sync::Arc;
use std::{collections::BTreeMap, sync::Mutex};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

// The use stays in the bounded custodian task set. The gate receives a ready
// signal and answers on a new authenticated IPC call. A lost answer closes TLS.
type Reply = oneshot::Sender<GateAnswer>;
pub(crate) type Waiting = Mutex<BTreeMap<[u8; 32], oneshot::Sender<(bool, Reply)>>>;
struct Pause {
    nonce: [u8; 32],
    source: Option<std::net::IpAddr>,
    internal: bool,
    reply: Mutex<Option<Reply>>,
}
tokio::task_local! {static WEBHOOK: Pause;}

impl Custodian {
    pub(crate) async fn connect_webhook(
        &self,
        call: UseCall,
        internal: bool,
        source: Option<std::net::IpAddr>,
    ) -> GateAnswer {
        let request = &call.passport.statement;
        let nonce = request.nonce;
        let rtk_proto::UseEffect::Journaled { .. } = request.effect else {
            return GateAnswer::Refused(Outcome::PolicyDenied);
        };
        if !matches!(
            request.use_name.as_str(),
            "bound:webhook-v1:deliver_event" | "bound:webhook-v1:deliver_keyed_event"
        ) {
            return GateAnswer::Refused(Outcome::PolicyDenied);
        }
        let (reply, receive) = oneshot::channel();
        let pause = Pause {
            nonce,
            internal,
            source,
            reply: Mutex::new(Some(reply)),
        };
        {
            let mut tasks = self
                .inner
                .use_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while tasks.try_join_next().is_some() {}
            if tasks.len() >= crate::serve::MAX_CONNECTIONS {
                return GateAnswer::Refused(Outcome::Overloaded);
            }
            let custodian = self.clone();
            tasks.spawn(WEBHOOK.scope(pause, async move {
                let answer = custodian.use_owned(call, None).await;
                if let Some(reply) = WEBHOOK.with(Pause::take) {
                    let _ = reply.send(GateAnswer::Use(answer));
                }
            }));
        }
        receive
            .await
            .unwrap_or(GateAnswer::Refused(Outcome::TargetUnavailable))
    }

    pub(crate) async fn release_webhook(&self, nonce: [u8; 32], allowed: bool) -> GateAnswer {
        let pending = self
            .inner
            .webhooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&nonce);
        let (reply, receive) = oneshot::channel();
        let Some(pending) = pending else {
            return GateAnswer::Refused(Outcome::TargetUnavailable);
        };
        if pending.send((allowed, reply)).is_err() {
            return GateAnswer::Refused(Outcome::TargetUnavailable);
        }
        receive
            .await
            .unwrap_or(GateAnswer::Refused(Outcome::OutcomeUnknown {
                reason: None,
            }))
    }

    async fn before_webhook(&self, internal: bool) -> bool {
        let Ok((nonce, expected, Some(ready))) =
            WEBHOOK.try_with(|pause| (pause.nonce, pause.internal, pause.take()))
        else {
            return false;
        };
        if expected != internal {
            let _ = ready.send(GateAnswer::Refused(Outcome::PolicyDenied));
            return false;
        }
        let (send, receive) = oneshot::channel();
        {
            let mut waiting = self
                .inner
                .webhooks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let std::collections::btree_map::Entry::Vacant(slot) = waiting.entry(nonce) else {
                return false;
            };
            slot.insert(send);
        }
        let allowed = if ready.send(GateAnswer::Done).is_ok()
            && let Ok((allowed, reply)) = receive.await
        {
            WEBHOOK.with(|pause| {
                *pause
                    .reply
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reply)
            });
            allowed
        } else {
            false
        };
        self.inner
            .webhooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&nonce);
        allowed
    }
}
impl Pause {
    fn take(&self) -> Option<Reply> {
        self.reply
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

/// The diagnostic of a request that failed before its first byte was written: nothing reached
/// the destination, so a retry under the same key cannot duplicate anything.
pub(crate) const NOT_SENT: &str = "request not sent";
/// The reason of a read that was sent and not answered. It changed nothing at the destination.
pub(crate) const READ_UNANSWERED: &str = "the read was not answered; make it again";

/// The diagnostic of a reply that is not released because it is [`coded`].
pub(crate) const CODED: &str = "the destination answered compressed, which cannot be scrubbed";

/// How a failed call ended, in the effect machine's terms (`rtk_delivery::ExternalResult`):
/// before any byte was sent, possibly with an effect at the destination, or without one. A read
/// without an answer can be made again like a call that never left.
pub(crate) fn external_result(error: &Error) -> rtk_delivery::ExternalResult {
    match error.outcome {
        Outcome::OutcomeUnknown { .. } => rtk_delivery::ExternalResult::Ambiguous,
        _ if [NOT_SENT, READ_UNANSWERED].contains(&error.reason) => {
            rtk_delivery::ExternalResult::PreCallFailure
        }
        _ => rtk_delivery::ExternalResult::FailedDefinite,
    }
}

/// Whether a reply's body came compressed, or coded in any other way: its bytes then do not show
/// what it holds, so no scrubber can release it. The custodian asks for no such reply.
pub(crate) fn coded(headers: &::http::HeaderMap, body: &[u8]) -> bool {
    let only = |name, plain: &str| {
        headers.get_all(name).iter().all(|value| {
            value.to_str().is_ok_and(|value| {
                value.split(',').map(str::trim).all(|coding| {
                    coding.is_empty()
                        || coding.eq_ignore_ascii_case("identity")
                        || coding.eq_ignore_ascii_case(plain)
                })
            })
        })
    };
    !body.is_empty()
        && !(only(::http::header::CONTENT_ENCODING, "identity")
            && only(::http::header::TRANSFER_ENCODING, "chunked"))
}

/// Log that the operator's network file does not open `port` to `protocol` (PRD §17.3). A log
/// carries no text, so the field's name is the protocol: `smtps: 465` is the entry `smtps:465` that
/// the file's `ports` lacks.
pub fn note_closed_port(step: rtk_env::log::Step, protocol: rtk_net::Protocol, port: u16) {
    macro_rules! closed {
        ($($variant:ident => $scheme:ident),+ $(,)?) => {
            match protocol {
                $(rtk_net::Protocol::$variant => rtk_env::log::note!(
                    Refused,
                    step,
                    "the custodian's network file does not open this port: its `ports` lacks this entry",
                    $scheme = port
                ),)+
            }
        };
    }
    closed!(
        Https => https,
        Wss => wss,
        Smtps => smtps,
        Imaps => imaps,
        Smtp => smtp,
        Imap => imap,
        Ssh => ssh,
        Postgres => postgresql,
    );
}

/// The operator's network policy, resolver and trust roots for the custodian's destinations.
#[derive(Clone)]
pub struct NetworkConfig {
    /// The §17.3 network policy (operator allowlist, ports, internal grants).
    pub policy: NetworkPolicy,
    /// The resolver; every A and AAAA answer is validated.
    pub dns: Arc<dyn Dns>,
    /// The trust roots for destination certificates.
    pub roots: TrustRoots,
    /// The clock certificates are checked against.
    pub clock: Arc<dyn Clock>,
}

impl Custodian {
    /// A network whose TLS accepts only the destination's pinned SPKI, when the policy pins one
    /// (an all-zero pin means certificate validation against the trust roots alone).
    pub(crate) fn network(&self, pin: Option<[u8; 32]>) -> Option<Network> {
        let config = self.inner.network.as_ref()?;
        let pins = match pin {
            Some(pin) if pin != [0; 32] => {
                // rtk-net requires a distinct backup for rotation; an unguessable one admits
                // only the pinned key.
                let backup = SpkiPin(rtk_crypto::sha256(&[pin.as_slice(), b"no-backup"].concat()));
                Some(SpkiPins::new(SpkiPin(pin), vec![backup]).ok()?)
            }
            _ => None,
        };
        let tls = ClientTls::new(config.roots.clone(), pins, None, config.clock.clone()).ok()?;
        Some(Network::new(config.policy.clone(), config.dns.clone(), tls))
    }

    /// Send one adapter-built request to the policy's pinned origin, placing the credential.
    /// A failure before the first byte is a definite failure; after it, `outcome-unknown`.
    /// `received` notes whether the request may have taken effect: it did not if it never left or
    /// was answered with a refusal ([`rtk_delivery::definite_refusal`]). The reply, headers and
    /// all, is kept there as it arrives (§7.11 Tier L).
    /// A destination that asks a bound token's proof for a nonce gets the request once more.
    pub(crate) async fn send_http(
        &self,
        manifest: &AdapterManifest,
        destination: &Destination,
        plan: &HttpPlan,
        value: &SecretValue,
        received: &crate::usepath::Received,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let (status, body, nonce) = self
            .send_proven(manifest, destination, plan, value, None, received)
            .await?;
        if nonce.is_none() || !plan.credential || value.proof_key().is_none() {
            return Ok((status, body));
        }
        let (status, body, _) = self
            .send_proven(manifest, destination, plan, value, nonce.as_ref(), received)
            .await?;
        Ok((status, body))
    }

    /// One request of [`Self::send_http`], and the nonce its answer asks for.
    async fn send_proven(
        &self,
        manifest: &AdapterManifest,
        destination: &Destination,
        plan: &HttpPlan,
        value: &SecretValue,
        nonce: Option<&::http::HeaderValue>,
        received: &crate::usepath::Received,
    ) -> Result<(u16, Zeroizing<Vec<u8>>, Option<::http::HeaderValue>)> {
        let Destination::Origin {
            origin,
            identity_pin,
        } = destination
        else {
            return Err(Error::denied(
                "an HTTP operation needs an origin destination",
            ));
        };
        let network = self
            .network(Some(*identity_pin))
            .ok_or_else(|| Error::new(Outcome::CapabilityAbsent, "no network configured"))?;
        let url = format!("{}{}", origin.trim_end_matches('/'), plan.path);
        let target = rtk_net::Destination::parse(&url)?;
        if target.origin().as_str() != rtk_net::Destination::parse(origin)?.origin().as_str() {
            return Err(Error::denied("request left the pinned origin"));
        }
        if target.url().strip_prefix(target.origin().as_str()) != Some(plan.path.as_str()) {
            return Err(crate::adapter::schema::outside());
        }
        let mut request = HttpRequest::new(
            plan.method.clone(),
            target,
            Zeroizing::new(plan.body.clone()),
        );
        for (name, value) in &plan.headers {
            request.headers.append(name.clone(), value.clone());
        }
        if plan.credential {
            place(&mut request, manifest.placement, value)?;
            crate::dpop::bind(
                &mut request.headers,
                value,
                &plan.method,
                request.destination.url(),
                nonce,
                self.now(),
            )?;
        }
        let webhook = manifest.id == "webhook-v1";
        let limits = Limits {
            response_bytes: manifest.max_response_bytes as usize,
            ..if webhook {
                Limits::webhook()
            } else {
                Limits::default()
            }
        };
        let progress = SendProgress::default();
        let earlier = received.sending();
        let sent = if webhook && let Ok(source) = WEBHOOK.try_with(|pause| pause.source) {
            let network = match source {
                Some(address) => network.with_source_address(address)?,
                None => network,
            };
            let deadline = tokio::time::Instant::now()
                + std::time::Duration::from_millis(limits.absolute.as_millis());
            let connection = network
                .connect_https(request.destination.clone(), limits, progress.clone())
                .await;
            match connection {
                Ok(connection) => {
                    let internal = connection.internal_exception().is_some();
                    let allowed =
                        tokio::time::timeout_at(deadline, self.before_webhook(internal)).await;
                    if !matches!(allowed, Ok(true)) {
                        if let Ok(nonce) = WEBHOOK.try_with(|pause| pause.nonce) {
                            self.inner
                                .webhooks
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(&nonce);
                        }
                        received.untaken(earlier);
                        return Err(Error::new(Outcome::TargetUnavailable, NOT_SENT));
                    }
                    connection.send_http(request, limits).await
                }
                Err(e) => Err(e),
            }
        } else {
            network.send(request, limits, progress.clone()).await
        };
        let status = match &sent {
            Ok(response) => Some(response.status.as_u16()),
            Err(e) => e.response_status,
        };
        if status.is_some() {
            received.answer();
        }
        if status.is_some_and(|code| {
            if webhook {
                rtk_delivery::webhook_refusal(code)
            } else {
                rtk_delivery::definite_refusal(code)
            }
        }) {
            received.refusal(earlier);
        }
        match sent {
            Ok(response) => {
                received.keep_reply(&response.headers, &response.body);
                if plan.credential && coded(&response.headers, &response.body) {
                    return Err(Error::failed(CODED));
                }
                let nonce = crate::dpop::asked_nonce(response.status, &response.headers);
                Ok((response.status.as_u16(), response.body, nonce))
            }
            Err(e) if e.is_pre_send() && !progress.first_byte_written() => {
                received.untaken(earlier);
                Err(Error::new(e.outcome(), NOT_SENT))
            }
            // The destination answered with a status other than success (a redirect, which is
            // never followed, included): the adapter's one fixed typed error.
            Err(e) if e.response_status.is_some_and(|s| !(200..300).contains(&s)) => {
                Err(crate::adapter::schema::fixed_error())
            }
            Err(_) => Err(Error::unknown(
                "the request may have reached the destination",
            )),
        }
    }
}

fn place(
    request: &mut HttpRequest,
    placement: CredentialPlacement,
    value: &SecretValue,
) -> Result<()> {
    let header = match placement {
        CredentialPlacement::Header { name, prefix } => {
            let mut bytes = Zeroizing::new(prefix.as_bytes().to_vec());
            bytes.extend_from_slice(value.expose());
            let mut header = ::http::HeaderValue::from_bytes(&bytes)
                .map_err(|_| Error::denied("credential is not a valid header value"))?;
            header.set_sensitive(true);
            let name = ::http::HeaderName::from_lowercase(name.as_bytes())
                .map_err(|_| Error::malformed("credential header name"))?;
            (name, header)
        }
        CredentialPlacement::BasicAuth => {
            let encoded = Zeroizing::new(data_encoding::BASE64.encode(value.expose()));
            let mut bytes = Zeroizing::new(b"Basic ".to_vec());
            bytes.extend_from_slice(encoded.as_bytes());
            let mut header = ::http::HeaderValue::from_bytes(&bytes)
                .map_err(|_| Error::denied("credential is not a valid header value"))?;
            header.set_sensitive(true);
            (::http::header::AUTHORIZATION, header)
        }
        _ => {
            return Err(Error::new(
                Outcome::CapabilityAbsent,
                "this credential placement is not built for HTTP in this build",
            ));
        }
    };
    request.headers.insert(header.0, header.1);
    Ok(())
}
