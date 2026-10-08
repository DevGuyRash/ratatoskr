//! Native/local opening over the sole outbound connector. No fragment enters HTTP.
use crate::{Error, Result, linkbox, urls::OpenUrl};
use rtk_net::{HttpRequest, Limits, Network, SendProgress};
use rtk_types::Outcome;
use zeroize::Zeroizing;

/// Fetch a box, retaining the original fragment on the caller's device. A shortener is
/// resolved by a non-consuming GET, then an explicitly requested POST goes to the pinned
/// broker. No redirect can replay a POST, forward credentials, or replace the fragment.
pub async fn fetch_box(
    network: &Network,
    url: &mut OpenUrl,
    fresh_key: Option<[u8; 32]>,
) -> Result<Zeroizing<Vec<u8>>> {
    let limits = Limits {
        response_bytes: linkbox::MAX_BOX_BYTES,
        ..Limits::default()
    };
    if url.verify_final_origin().is_err() {
        let location = shortener_location(network, url.destination().clone(), limits).await?;
        url.redirect(&location)?;
    }
    url.verify_final_origin()?;
    let method = if fresh_key.is_some() {
        http::Method::POST
    } else {
        http::Method::GET
    };
    let body = match fresh_key {
        Some(key) if key != [0; 32] => rtk_codec::to_vec(&key)?,
        Some(_) => return Err(Error::malformed()),
        None => vec![],
    };
    let mut request = HttpRequest::new(method, url.destination().clone(), Zeroizing::new(body));
    request.headers.insert(
        http::header::ACCEPT,
        http::HeaderValue::from_static("application/octet-stream"),
    );
    let response = network
        .send(request, limits, SendProgress::default())
        .await?;
    if response.status == http::StatusCode::NOT_FOUND {
        return Err(Error::hidden());
    }
    if !response.status.is_success() {
        return Err(Error::new(Outcome::Failed, "box fetch refused"));
    }
    // Reject an instruction page or a redirect response before callers pay for crypto.
    linkbox::bounded_age(&response.body)?;
    Ok(response.body)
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
