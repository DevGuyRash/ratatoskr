//! One signed delivery attempt (PRD §17.3 "Delivery authentication", §25 C1 clocks): connect to
//! the validated address, decide once more, sign with a fresh timestamp and send. The effect
//! machines that own retries and outcomes all send through here, so a sink sees one wire form.
use crate::{
    Error, Result,
    event::{FrozenEvent, PayloadKind},
    registration::Registration,
    signing::{MacAdapter, SignedWebhookHeaders, WebhookSigner},
};
use rtk_crypto::ComputePool;
use rtk_env::Clock;
use rtk_net::{HttpRequest, Limits, Network, SendProgress};
use std::{
    future::{Future, poll_fn},
    task::Poll,
};
use zeroize::Zeroizing;

/// What an attempt is made with.
pub struct Sender<'a, M> {
    pub network: &'a Network,
    pub compute: &'a ComputePool,
    pub clock: &'a dyn Clock,
    pub mac: &'a M,
    /// The journaled attempt a custodian-held key may sign for.
    pub attempt: Option<rtk_delivery::CallPermit>,
}
impl<M: MacAdapter> Sender<'_, M> {
    /// `Ok` is the status the sink answered with. An error with no first byte in `progress`
    /// never reached the sink; one after it leaves the outcome unknown. `recheck` runs after the
    /// connection is made, immediately before anything is sent.
    pub async fn post(
        &self,
        registration: &Registration,
        event: &FrozenEvent,
        signers: &[&WebhookSigner],
        progress: &SendProgress,
        recheck: impl Future<Output = Result<()>> + Send,
    ) -> Result<u16> {
        let settings = registration.operational_defaults();
        let limits = if event.kind() == PayloadKind::Ping {
            Limits::ping_with_defaults(settings)?
        } else {
            Limits::webhook_with_defaults(settings)?
        };
        let destination =
            crate::registration::https_with_defaults(&registration.config().sink_url, settings)?;
        let attempt = async {
            let connection = self
                .network
                .connect_https(destination.clone(), limits, progress.clone())
                .await?;
            if connection
                .internal_exception()
                .map(|origin| origin.as_str())
                != registration.internal_exception()
            {
                return Err(Error::policy(
                    "internal destination exception changed; redeclare registration",
                ));
            }
            recheck.await?;
            let headers = SignedWebhookHeaders::sign(
                signers,
                event.id().as_str(),
                self.clock.now(),
                event.bytes(),
                self.mac,
                self.compute,
                self.attempt,
            )
            .await?;
            let mut request = HttpRequest::new(
                http::Method::POST,
                destination,
                Zeroizing::new(event.bytes().to_vec()),
            );
            headers.insert_into(&mut request.headers)?;
            request.headers.insert(
                "content-type",
                http::HeaderValue::from_static(event.content_type()),
            );
            let send = connection.send_http(request, limits);
            tokio::pin!(send);
            // Status is sufficient evidence of acknowledgment. A slow or excessive response body
            // must not turn an already observed 2xx into an ambiguous effect at the deadline.
            poll_fn(|cx| {
                let polled = send.as_mut().poll(cx);
                if let Some(status) = progress.response_status() {
                    return Poll::Ready(Ok(status));
                }
                match polled {
                    Poll::Ready(Ok(response)) => Poll::Ready(Ok(response.status.as_u16())),
                    Poll::Ready(Err(error)) => Poll::Ready(Err(Error::from(error))),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        };
        tokio::time::timeout(
            std::time::Duration::from_millis(settings.webhook_attempt_deadline.as_millis()),
            attempt,
        )
        .await
        .unwrap_or_else(|_| Err(Error::unknown("attempt deadline")))
    }
}

/// Ask an E2 sink what became of an event. The convention is a GET to the registered URL with
/// `webhook-id`. A 200 body `{"webhook-id":id,"status":"acknowledged"}` is Found;
/// `status:"not-found"` is NotFound. Every other answer is Unknown: completion is never guessed
/// from a bare 2xx.
pub async fn lookup(
    network: &Network,
    registration: &Registration,
    url: &str,
    event: &crate::event::EventId,
) -> Result<(
    rtk_delivery::LookupResult,
    core::result::Result<rtk_net::HttpResponse, rtk_net::Error>,
)> {
    use rtk_delivery::LookupResult;
    let settings = registration.operational_defaults();
    let mut request = HttpRequest::new(
        http::Method::GET,
        crate::registration::https_with_defaults(url, settings)?,
        Zeroizing::new(Vec::new()),
    );
    request.headers.insert(
        crate::signing::WEBHOOK_ID_HEADER,
        event
            .as_str()
            .parse()
            .map_err(|_| Error::malformed("event id header"))?,
    );
    let response = network
        .send(
            request,
            Limits::webhook_with_defaults(settings)?,
            SendProgress::default(),
        )
        .await;
    let body: Option<serde_json::Value> = response
        .as_ref()
        .ok()
        .filter(|response| response.status.is_success())
        .and_then(|response| serde_json::from_slice(&response.body).ok());
    let result = match body {
        Some(body) if body["webhook-id"] == event.as_str() => match body["status"].as_str() {
            Some("acknowledged") => LookupResult::Found,
            Some("not-found") => LookupResult::NotFound,
            _ => LookupResult::Unknown,
        },
        _ => LookupResult::Unknown,
    };
    Ok((result, response))
}
