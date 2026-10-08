use crate::{
    Error, ErrorKind, HttpRequest, HttpResponse, Limits, Network, SendProgress,
    error::Result,
    http_client::{MAX_HEADER_BYTES, USER_AGENT},
};
use bytes::Bytes;
use http::header;
use std::sync::Arc;
use tokio::time::timeout_at;
use zeroize::Zeroizing;

impl Network {
    /// One HTTP/2 attempt (including APNs), using the same DNS policy, TLS 1.3
    /// identity/pins, body caps, deadlines and progress contract as [`Self::send`].
    /// Requires ALPN `h2`; no HTTP/1 fallback, redirects or automatic retries.
    /// The connection driver is owned by this future: cancellation closes it.
    pub async fn send_http2(
        &self,
        request: HttpRequest,
        limits: Limits,
        progress: SendProgress,
    ) -> Result<HttpResponse> {
        request.check(limits)?;
        if request.headers.contains_key("keep-alive")
            || request
                .headers
                .get_all("te")
                .iter()
                .any(|v| v != "trailers")
        {
            return Err(Error::new(ErrorKind::InvalidRequest));
        }
        let mut outgoing = http::Request::builder()
            .method(request.method)
            .uri(request.destination.url())
            .version(http::Version::HTTP_2)
            .body(())
            .map_err(|_| Error::new(ErrorKind::InvalidRequest))?;
        *outgoing.headers_mut() = request.headers;
        outgoing.headers_mut().insert(
            header::USER_AGENT,
            header::HeaderValue::from_static(USER_AGENT),
        );
        outgoing
            .headers_mut()
            .insert(header::CONTENT_LENGTH, request.body.len().into());
        let (deadline, connect_deadline) = limits.deadlines()?;
        // Change only ALPN on the checked profile; callers cannot weaken TLS.
        let mut network = self.clone();
        let mut config = (*network.tls.config).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        network.tls.config = Arc::new(config);
        let mut connection = network
            .connect(
                request.destination,
                deadline,
                connect_deadline,
                progress.clone(),
            )
            .await?;
        if connection.alpn_protocol() != Some(b"h2") {
            return Err(Error::new(ErrorKind::Tls));
        }
        let exception = connection.internal_exception().cloned();
        // The connection preface and initial SETTINGS frame are protocol setup, not application
        // request bytes. Mark the progress boundary when h2 accepts the request below.
        connection.suppress_application_writes();
        let run = async {
            let (mut sender, driver) = h2::client::Builder::new()
                .enable_push(false)
                .max_concurrent_streams(1)
                .max_header_list_size(MAX_HEADER_BYTES as u32)
                .max_send_buffer_size(limits.request_bytes.min(u32::MAX as usize))
                .handshake::<_, Bytes>(&mut connection)
                .await
                .map_err(|_| Error::new(ErrorKind::Transport))?;
            let operation = async {
                let (response, mut stream) = sender
                    .send_request(outgoing, request.body.is_empty())
                    .map_err(|_| Error::new(ErrorKind::Transport))?;
                progress.mark_application_write();
                if !request.body.is_empty() {
                    stream
                        .send_data(Bytes::from_owner(request.body), true)
                        .map_err(|_| Error::new(ErrorKind::Transport))?;
                }
                let response = response
                    .await
                    .map_err(|_| Error::new(ErrorKind::Transport))?;
                let (parts, mut incoming) = response.into_parts();
                progress.received(parts.status.as_u16());
                if parts.status.is_redirection() {
                    return Err(Error::new(ErrorKind::Redirect));
                }
                if parts
                    .headers
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .is_some_and(|n| n > limits.response_bytes as u64)
                {
                    return Err(Error::new(ErrorKind::ResponseTooLarge));
                }
                let mut body = Zeroizing::new(Vec::new());
                while let Some(chunk) = incoming.data().await {
                    let chunk = chunk.map_err(|_| Error::new(ErrorKind::Transport))?;
                    if chunk.len() > limits.response_bytes.saturating_sub(body.len()) {
                        return Err(Error::new(ErrorKind::ResponseTooLarge));
                    }
                    body.extend_from_slice(&chunk);
                    incoming
                        .flow_control()
                        .release_capacity(chunk.len())
                        .map_err(|_| Error::new(ErrorKind::Transport))?;
                }
                // Consume trailers so a malformed or reset final frame cannot be success.
                incoming
                    .trailers()
                    .await
                    .map_err(|_| Error::new(ErrorKind::Transport))?;
                Ok(HttpResponse {
                    status: parts.status,
                    headers: parts.headers,
                    body,
                    first_byte_written: progress.first_byte_written(),
                    internal_exception: exception,
                })
            };
            tokio::pin!(driver, operation);
            tokio::select! {
                result = &mut operation => result,
                // Drain a response already buffered when the peer closes. The
                // operation still observes resets/errors and the original deadline.
                _ = &mut driver => operation.await,
            }
        };
        let result = timeout_at(deadline, run)
            .await
            .unwrap_or_else(|_| Err(Error::new(ErrorKind::Deadline)));
        result.map_err(|mut err| {
            // h2 stringifies custom I/O causes. The owned connection retains
            // the typed cause after its borrowed protocol driver is dropped.
            if err.kind == ErrorKind::Transport {
                err = connection.error();
            }
            err.response_status = progress.response_status();
            err.with_progress(progress.first_byte_written())
        })
    }
}
