//! Native/local opening over the sole outbound connector. No fragment enters HTTP.
use crate::{Error, Result, linkbox, urls::OpenUrl};
use rtk_net::{HttpRequest, Limits, Network, SendProgress};
use rtk_types::Outcome;
use zeroize::Zeroizing;

/// The machine-readable L0 page (§13.9). These are discovery hints. A requester
/// must verify the admission key against the current signed space card before use.
pub const HANDLE: &str = "application/vnd.ratatoskr.admission-handle";

#[derive(serde::Serialize, serde::Deserialize)]
pub struct AdmissionHandle {
    pub link: rtk_types::LinkId,
    pub space: rtk_types::SpaceId,
    pub key: rtk_crypto::X25519Public,
}

pub async fn fetch_handle(
    network: &Network,
    url: &crate::urls::PublicLinkUrl,
) -> Result<AdmissionHandle> {
    let mut request = HttpRequest::new(
        http::Method::GET,
        url.destination()?,
        Zeroizing::new(vec![]),
    );
    request
        .headers
        .insert(http::header::ACCEPT, http::HeaderValue::from_static(HANDLE));
    let response = network
        .send(
            request,
            Limits {
                response_bytes: 4096,
                ..Default::default()
            },
            SendProgress::default(),
        )
        .await?;
    if response.status != http::StatusCode::OK
        || response
            .headers
            .get(http::header::CONTENT_TYPE)
            .is_none_or(|value| value != HANDLE)
    {
        return Err(Error::hidden());
    }
    let handle: AdmissionHandle = rtk_codec::from_slice(&response.body)?;
    if handle.link != url.id() {
        return Err(Error::new(Outcome::TargetMismatch, "admission handle"));
    }
    Ok(handle)
}

/// A message reader only accepts a sealed snapshot. On POST also send the selector as
/// the body so a broker unaware of this request cannot mistake it for an empty redemption.
pub const SNAPSHOT_BOX: &str = "application/vnd.ratatoskr.snapshot+age";

pub async fn fetch_snapshot_box(
    network: &Network,
    url: &mut OpenUrl,
    redeem: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    fetch_box_with(network, url, redeem, |mut request, limits| async move {
        request.headers.insert(
            http::header::ACCEPT,
            http::HeaderValue::from_static(SNAPSHOT_BOX),
        );
        if redeem {
            request.body.extend_from_slice(SNAPSHOT_BOX.as_bytes());
        }
        let response = network
            .send(request, limits, SendProgress::default())
            .await?;
        if response.status == http::StatusCode::NOT_ACCEPTABLE {
            return Err(Error::new(
                Outcome::TargetMismatch,
                "link does not hold messages",
            ));
        }
        Ok(response)
    })
    .await
}

/// Fetch a box, retaining the original fragment on the caller's device. A shortener is
/// resolved by a non-consuming GET, then an explicitly requested POST goes to the pinned
/// broker. No redirect can replay a POST, forward credentials, or replace the fragment.
pub async fn fetch_box(
    network: &Network,
    url: &mut OpenUrl,
    redeem: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    fetch_box_with(network, url, redeem, |request, limits| async move {
        Ok(network
            .send(request, limits, SendProgress::default())
            .await?)
    })
    .await
}

/// Resolve a short name before checking the requested identifier. A caller can then
/// choose the final origin's network and reject a mismatch before a consuming POST.
pub async fn resolve_box(network: &Network, url: &mut OpenUrl) -> Result<()> {
    if url.verify_final_origin().is_err() {
        let location =
            shortener_location(network, url.destination().clone(), Limits::default()).await?;
        url.redirect(&location)?;
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Disclosure,
            "resolved short link to pinned origin"
        );
    }
    url.verify_final_origin()
}

/// Native fetchers provide their accepted OHTTP route and disclosure callback (§5, A4).
/// The existing URL, size, origin and box parser guards remain shared with direct opening.
pub async fn fetch_box_with<F, Fut>(
    network: &Network,
    url: &mut OpenUrl,
    redeem: bool,
    fetch: F,
) -> Result<Zeroizing<Vec<u8>>>
where
    F: Fn(HttpRequest, Limits) -> Fut,
    Fut: std::future::Future<Output = Result<rtk_net::HttpResponse>>,
{
    let limits = Limits {
        response_bytes: linkbox::MAX_BOX_BYTES,
        ..Limits::default()
    };
    resolve_box(network, url).await?;
    let method = if redeem {
        http::Method::POST
    } else {
        http::Method::GET
    };
    let request = HttpRequest::new(method, url.destination().clone(), Zeroizing::new(vec![]));
    let response = fetch(request, limits).await?;
    if response.status == http::StatusCode::NOT_FOUND {
        return Err(Error::new(Outcome::NotFound, crate::LINK_MISSING));
    }
    if !response.status.is_success() {
        return Err(Error::new(Outcome::Failed, "box fetch refused"));
    }
    // Reject an instruction page or a redirect response before callers pay for crypto.
    linkbox::bounded_age(&response.body)?;
    Ok(response.body)
}

/// Redeem a ticket at its link's public URL, for a device that holds no session with the broker
/// (§4.2). The same body again gets the same answer.
pub async fn redeem_ticket(
    network: &Network,
    url: &str,
    submission: Zeroizing<Vec<u8>>,
) -> Result<crate::tickets::TicketAnswer> {
    let destination = rtk_net::Destination::parse(url).map_err(|_| Error::malformed())?;
    let request = HttpRequest::new(http::Method::POST, destination, submission);
    let response = network
        .send(request, Limits::default(), SendProgress::default())
        .await?;
    if response.status == http::StatusCode::NOT_FOUND {
        return Err(Error::new(Outcome::NotFound, crate::LINK_MISSING));
    }
    if !response.status.is_success() {
        return Err(Error::new(Outcome::Failed, "ticket redemption refused"));
    }
    Ok(rtk_codec::from_slice(&response.body)?)
}

/// rtk-net's effect-bearing send deliberately rejects redirects without returning headers.
/// This read-only exception uses its validated, pinned HTTPS connection and bounded hyper
/// parser to inspect one Location. It never follows it, sends credentials, or reads a body.
async fn shortener_location(
    network: &Network,
    destination: rtk_net::Destination,
    limits: Limits,
) -> Result<String> {
    let connection = network
        .connect_https(destination.clone(), limits, SendProgress::default())
        .await?;
    let parsed = url::Url::parse(destination.url()).map_err(|_| Error::malformed())?;
    let authority = parsed[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(parsed.path())
        .header("host", authority)
        .header("user-agent", rtk_net::USER_AGENT)
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .map_err(|_| Error::malformed())?;
    let operation = async {
        let (mut sender, driver) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(16 * 1024)
            .handshake(hyper_util::rt::TokioIo::new(connection))
            .await
            .map_err(|_| Error::new(Outcome::Failed, "shortener HTTP handshake"))?;
        let response = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| Error::new(Outcome::Failed, "shortener redirect response"))?;
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                return Err(Error::denied());
            }
            let location = response
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .filter(|v| v.len() <= 2048)
                .ok_or_else(Error::malformed)?;
            Ok(location.to_owned())
        };
        tokio::pin!(driver, response);
        tokio::select! {result=&mut response=>result,_=&mut driver=>response.await}
    };
    tokio::time::timeout(
        std::time::Duration::from_millis(limits.absolute.as_millis()),
        operation,
    )
    .await
    .map_err(|_| Error::new(Outcome::Failed, "shortener redirect deadline"))?
}
