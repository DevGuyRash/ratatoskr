//! HTTPS session binding (§4.9, §5). The ordinary session driver owns the handshake,
//! outbox and cursors. Only this binding translates batches into per-request proofs.

use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use futures::{
    FutureExt,
    future::{BoxFuture, Fuse},
};
use http::{Method, StatusCode};
use rtk_crypto::SigningKey;
use rtk_net::{Connection, Destination, HttpRequest, Limits, Network, SendProgress};
use rtk_proto::{
    Frame, HttpRequestProof, ProtoError, SessionClose, SessionId, Signed, TransportError,
};
use rtk_types::Timestamp;
use tokio::sync::mpsc;

use crate::{Endpoint, Result, SdkError, WssConnector, client::SessionBatch};

struct Auth {
    pool: Arc<rtk_crypto::ComputePool>,
    key: SigningKey,
    session: SessionId,
    issued_at: Timestamp,
    proof_expires: Timestamp,
    ready_expires: OnceLock<Timestamp>,
    clock: Arc<dyn rtk_env::Clock>,
    nonce: AtomicU64,
}

impl Auth {
    async fn request(
        &self,
        base: &str,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<HttpRequest> {
        // The key and counter are fresh for each challenge, shared with cleanup across reconnects.
        let nonce = self.nonce.fetch_add(1, Ordering::Relaxed);
        let key = self.key.clone();
        let session = self.session;
        let timestamp = self.clock.now();
        let path_text = path.to_owned();
        let method_text = method.to_string();
        let (body, value) = self
            .pool
            .submit(move || -> Result<_> {
                let proof = HttpRequestProof {
                    session,
                    method: method_text,
                    path: path_text,
                    body_hash: rtk_crypto::sha256(&body),
                    timestamp,
                    nonce: u128::from(nonce).to_be_bytes(),
                };
                let signed = Signed::sign(proof, &key)?;
                Ok((body, BASE64URL_NOPAD.encode(&rtk_codec::to_vec(&signed)?)))
            })?
            .await??;
        let mut request = HttpRequest::new(
            method,
            Destination::parse(&format!("{base}{path}"))?,
            body.into(),
        );
        request.headers.insert(
            rtk_broker::PROOF_HEADER,
            value
                .parse()
                .map_err(|_| SdkError::Invalid("request proof"))?,
        );
        Ok(request)
    }
}

// A connector can decorate the transport. Scope the private signer to this single
// send so even a wrapping transport can forward prove without receiving key material.
tokio::task_local! {
    static PROVING: Arc<Auth>;
}

pub(crate) async fn prove(
    endpoint: &Endpoint,
    key: &SigningKey,
    challenge: &rtk_proto::BrokerChallenge,
    proof_expires: Timestamp,
    transport: &mut impl rtk_proto::FrameTransport,
    frame: Frame,
) -> Result<(), TransportError> {
    let auth = Arc::new(Auth {
        pool: endpoint.pool.clone(),
        key: key.clone(),
        session: challenge.session,
        issued_at: challenge.issued_at,
        proof_expires,
        ready_expires: OnceLock::new(),
        clock: endpoint.clock(),
        nonce: AtomicU64::new(0),
    });
    PROVING.scope(auth, transport.send(frame)).await
}

/// Even if the answer to prove or a batch was lost, don't present the device twice.
/// Keep the old proof capability until the broker has closed or forgotten the session.
#[derive(Clone)]
pub(crate) struct Previous {
    base: String,
    auth: Arc<Mutex<Option<Arc<Auth>>>>,
}

impl Previous {
    fn auth(&self) -> Option<Arc<Auth>> {
        self.auth.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// A hello alone establishes no device session on either binding. Before sending
    /// the device proof, use the fresh, verified broker challenge as the clock.
    /// If ready was lost, the signed proof still caps the broker's lifetime.
    pub(crate) fn require_expired(&self) -> Result<(), TransportError> {
        let now = PROVING
            .try_with(|auth| auth.issued_at)
            .map_err(|_| TransportError::Closed)?;
        let mut previous = self.auth.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(auth) = previous.as_ref() {
            let expires = auth
                .ready_expires
                .get()
                .copied()
                .unwrap_or(auth.proof_expires);
            if now < expires {
                return Err(TransportError::Closed);
            }
        }
        *previous = None;
        Ok(())
    }

    pub(crate) async fn close(&self, network: &Network, limits: Limits) -> Result<()> {
        let Some(auth) = self.auth() else {
            return Ok(());
        };
        let close = Frame::wrap(0, &SessionClose { reason: None })?;
        let request = auth
            .request(
                &self.base,
                Method::POST,
                "/v1/frames",
                rtk_codec::to_vec(std::slice::from_ref(&close))?,
            )
            .await?;
        let response = network
            .send(request, limits, SendProgress::default())
            .await?;
        if response.status == StatusCode::UNAUTHORIZED
            || (response.status == StatusCode::OK && decode(&response.body)?.is_empty())
        {
            return Ok(());
        }
        Err(TransportError::Closed.into())
    }
}

pub(crate) struct Fallback {
    network: Network,
    limits: Limits,
    previous: Previous,
    prove: Option<Connection>,
    last_batch: u64,
    replies: VecDeque<Frame>,
    live: Option<Live>,
    upgrade: BoxFuture<'static, ()>,
}

fn decode(bytes: &[u8]) -> Result<Vec<Frame>> {
    Ok(rtk_codec::from_slice(bytes)?)
}

impl Fallback {
    pub(crate) async fn connect(
        network: Network,
        ws: Destination,
        limits: Limits,
        exporter: &mut [u8; 32],
        unclosed: Option<Previous>,
    ) -> Result<(Self, Previous)> {
        let destination = WssConnector::https_destination(&ws)?;
        let base = destination.origin().as_str().to_owned();
        // Prove must travel on precisely the connection whose exporter the device signs.
        let prove = network
            .connect_https(destination, limits, SendProgress::default())
            .await?;
        prove.export_keying_material(exporter, crate::EXPORTER_LABEL, None)?;
        // Keep the old cleanup key across failed hellos and early challenges.
        // Only the verified expiry check before prove clears this shared slot.
        let previous = unclosed.unwrap_or_else(|| Previous {
            base,
            auth: Arc::default(),
        });
        let probe = network.clone();
        let upgrade = Box::pin(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                // Probe the upgrade alone. A second authenticated session would flag a clone.
                if probe
                    .connect_websocket(ws.clone(), limits, SendProgress::default())
                    .await
                    .is_ok()
                {
                    return;
                }
            }
        });
        Ok((
            Self {
                network,
                limits,
                previous: previous.clone(),
                prove: Some(prove),
                last_batch: 0,
                replies: VecDeque::new(),
                live: None,
                upgrade,
            },
            previous,
        ))
    }

    pub(crate) async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        self.submit(frame).await.map_err(|error| match error {
            SdkError::Proto(error) => TransportError::Frame(error),
            _ => TransportError::Closed,
        })
    }

    async fn submit(&mut self, frame: Frame) -> Result<()> {
        if frame.is::<rtk_proto::SessionProve>() {
            let auth = PROVING
                .try_with(Arc::clone)
                .map_err(|_| TransportError::Closed)?;
            let mut slot = self.previous.auth.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_some() {
                return Err(TransportError::Closed.into());
            }
            *slot = Some(auth);
        }
        let base = &self.previous.base;
        // A hello belongs to the new connection, even while the slot holds
        // the previous session for cleanup.
        let auth = if frame.is::<rtk_proto::ClientHello>() {
            None
        } else {
            self.previous.auth()
        };
        let response = if SessionBatch::is(&frame) {
            let auth = auth.ok_or(TransportError::Closed)?;
            // A decorating transport may forward a batch, but cannot change it or
            // replay it under a new HTTP proof.
            let key = auth.key.verifying_key();
            let session = auth.session;
            let last = self.last_batch;
            let (number, body) = auth
                .pool
                .submit(move || -> Result<_> {
                    let signed = SessionBatch::open(&frame)?;
                    let batch = signed.verify(&key)?;
                    if batch.session != session || batch.batch <= last {
                        return Err(TransportError::Closed.into());
                    }
                    Ok((batch.batch, rtk_codec::to_vec(&batch.frames)?))
                })?
                .await??;
            self.last_batch = number;
            let request = auth
                .request(base, Method::POST, "/v1/frames?live=1", body)
                .await?;
            let reply = self
                .network
                .send(request, self.limits, SendProgress::default())
                .await?;
            if reply.status != StatusCode::OK {
                return Err(TransportError::Closed.into());
            }
            decode(&reply.body)?
        } else {
            let path = if auth.is_some() { "prove" } else { "hello" };
            let dest = Destination::parse(&format!("{base}/v1/session/{path}"))?;
            let request = HttpRequest::new(Method::POST, dest, frame.encode()?.into());
            let reply = if auth.is_some() {
                self.prove
                    .take()
                    .ok_or(TransportError::Closed)?
                    .send_http(request, self.limits)
                    .await?
            } else {
                self.network
                    .send(request, self.limits, SendProgress::default())
                    .await?
            };
            if reply.status != StatusCode::OK {
                return Err(TransportError::Closed.into());
            }
            let answer = Frame::decode(&reply.body, self.limits.response_bytes)?;
            if let Some(auth) = auth
                && let Ok(ready) = answer.open::<rtk_proto::SessionReady>()
                && ready.session == auth.session
            {
                let _ = auth
                    .ready_expires
                    .set(ready.expires.min(auth.proof_expires));
            }
            vec![answer]
        };
        // Do not let a peer build an unbounded response queue while commands keep
        // winning select. Reconnecting resumes from the last applied cursor.
        let mut bytes = 0usize;
        for item in self.replies.iter().chain(&response) {
            bytes = bytes
                .saturating_add(item.body.len() + item.op.len() + std::mem::size_of::<Frame>());
            if bytes > self.limits.response_bytes.saturating_mul(2) {
                return Err(TransportError::Closed.into());
            }
        }
        self.replies.extend(response);
        Ok(())
    }

    pub(crate) async fn recv(&mut self) -> Result<Frame, TransportError> {
        if let Some(frame) = self.replies.pop_front() {
            return Ok(frame);
        }
        let live = self.live.get_or_insert_with(|| {
            Live::new(self.network.clone(), self.previous.clone(), self.limits)
        });
        tokio::select! {
            biased;
            () = &mut self.upgrade => Err(TransportError::Closed),
            frame = live.next() => frame,
        }
    }
}

// Keep both halves across cancelled recv calls (commands and maintenance ticks).
// No detached reader can consume another delivery after the transport is dropped.
struct Live {
    reader: Fuse<BoxFuture<'static, Result<()>>>,
    frames: mpsc::Receiver<Frame>,
}

impl Live {
    fn new(network: Network, previous: Previous, limits: Limits) -> Self {
        let (tx, frames) = mpsc::channel(1);
        let reader: BoxFuture<'static, Result<()>> = Box::pin(async move {
            let auth = previous.auth().ok_or(TransportError::Closed)?;
            let wait = (limits.absolute.as_millis() / 2).max(1);
            let path = format!("/v1/poll?wait_ms={wait}");
            loop {
                let request = auth
                    .request(&previous.base, Method::GET, &path, vec![])
                    .await?;
                let response = match network.send(request, limits, SendProgress::default()).await {
                    Ok(response) if response.status == StatusCode::OK => response,
                    Ok(response)
                        if matches!(
                            response.status,
                            StatusCode::UNAUTHORIZED | StatusCode::TOO_MANY_REQUESTS
                        ) =>
                    {
                        return Err(TransportError::Closed.into());
                    }
                    Ok(_) => break,
                    // A lost page may already have advanced the broker's delivery
                    // position. Reopen from the locally applied cursor.
                    Err(error) => return Err(error.into()),
                };
                for frame in decode(&response.body)? {
                    tx.send(frame).await.map_err(|_| TransportError::Closed)?;
                }
            }
            // A proxy may refuse long polls while accepting streaming GETs.
            let request = auth
                .request(&previous.base, Method::GET, "/v1/events", vec![])
                .await?;
            let limits = limits.event_stream();
            let connection = network
                .connect_https(request.destination.clone(), limits, SendProgress::default())
                .await?;
            let (chunks, mut rx) = mpsc::channel(1);
            let stream = connection.receive_events(request, limits, chunks);
            let consume = async {
                let mut line = Vec::new();
                while let Some(chunk) = rx.recv().await {
                    for byte in chunk {
                        if byte == b'\n' {
                            if let Some(frame) = event(&line, limits.response_bytes)? {
                                tx.send(frame).await.map_err(|_| TransportError::Closed)?;
                            }
                            line.clear();
                        } else {
                            line.push(byte);
                        }
                    }
                }
                Ok::<_, SdkError>(())
            };
            let (result, parsed) = tokio::join!(stream, consume);
            parsed?;
            // Even a deadline can cut through a delivery. As with a lost poll,
            // restart from the durable cursor instead of skipping that frame.
            result?;
            Ok(())
        });
        Self {
            reader: reader.fuse(),
            frames,
        }
    }

    async fn next(&mut self) -> Result<Frame, TransportError> {
        tokio::select! {
            biased;
            frame = self.frames.recv() => frame.ok_or(TransportError::Closed),
            _ = &mut self.reader => self.frames.try_recv().map_err(|_| TransportError::Closed),
        }
    }
}

/// The broker sends one unpadded URL-safe base64 frame per data line.
fn event(line: &[u8], limit: usize) -> Result<Option<Frame>> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() || line.starts_with(b":") {
        return Ok(None);
    }
    let data = line
        .strip_prefix(b"data: ")
        .ok_or(ProtoError::Invalid("event field"))?;
    let bytes = BASE64URL_NOPAD
        .decode(data)
        .map_err(|_| ProtoError::Invalid("event encoding"))?;
    Ok(Some(Frame::decode(&bytes, limit)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn events_only_accept_bounded_canonical_frames(line in proptest::collection::vec(any::<u8>(), 0..1024), limit in 0usize..512) {
            let mut data = b"data: ".to_vec();
            data.extend_from_slice(BASE64URL_NOPAD.encode(&line).as_bytes());
            if let Ok(Some(frame)) = event(&data, limit) {
                prop_assert!(line.len() <= limit);
                prop_assert_eq!(frame.encode().unwrap(), line);
            } else {
                prop_assert!(Frame::decode(&line, limit).is_err());
            }
        }
    }
}
