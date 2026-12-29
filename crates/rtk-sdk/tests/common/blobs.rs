//! Test-only blob binding over real TLS. Production session/PoP routing is the broker's seam.
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use rtk_net::{Destination, HttpRequest, Limits, Network, SendProgress};
use rtk_sdk::{BlobTransport, Result};
use rtk_types::{MessageRef, Outcome, SpaceId};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

type Chunks = Arc<Mutex<BTreeMap<(SpaceId, [u8; 32], u32), Vec<u8>>>>;
pub struct Blobs {
    broker: rtk_crypto::SigningKey,
    network: Network,
    url: String,
    chunks: Chunks,
    tasks: tokio::task::JoinSet<()>,
    pub held_deletes: std::sync::atomic::AtomicUsize,
    gets: std::sync::atomic::AtomicUsize,
}
impl Blobs {
    pub async fn start(pki: &super::Pki) -> Self {
        let ca = rtk_testkit::TestCa::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
        let chunks: Chunks = Arc::new(Mutex::new(BTreeMap::new()));
        let shared = chunks.clone();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                while connections.try_join_next().is_some() {}
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                if connections.len() >= 16 {
                    continue;
                }
                let tls = acceptor.clone();
                let store = shared.clone();
                connections.spawn(async move {
                    let Ok(stream) = tls.accept(socket).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let store = store.clone();
                            async move {
                                let path = request.uri().path().to_owned();
                                let body = Limited::new(request.into_body(), 128 * 1024)
                                    .collect()
                                    .await
                                    .unwrap()
                                    .to_bytes();
                                let (space, hash, index, bytes): (SpaceId, [u8; 32], u32, Vec<u8>) =
                                    rtk_codec::from_slice(&body).unwrap();
                                let mut store = store.lock().unwrap();
                                let output = match path.as_str() {
                                    "/put" => {
                                        store.insert((space, hash, index), bytes);
                                        Vec::new()
                                    }
                                    "/get" => store
                                        .get(&(space, hash, index))
                                        .cloned()
                                        .unwrap_or_default(),
                                    "/delete" => {
                                        store.retain(|(s, h, _), _| *s != space || *h != hash);
                                        Vec::new()
                                    }
                                    _ => Vec::new(),
                                };
                                Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                    Bytes::from(output),
                                )))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            broker: pki.broker.clone(),
            network: super::loopback_network(&ca, pki.clock.clone(), &[port]),
            url: format!("https://127.0.0.1:{port}"),
            chunks,
            tasks,
            held_deletes: Default::default(),
            gets: Default::default(),
        }
    }
    async fn call(
        &self,
        op: &str,
        space: SpaceId,
        hash: [u8; 32],
        index: u32,
        bytes: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let request = HttpRequest::new(
            http::Method::POST,
            Destination::parse(&format!("{}/{op}", self.url))?,
            Zeroizing::new(rtk_codec::to_vec(&(space, hash, index, bytes))?),
        );
        let response = self
            .network
            .send(
                request,
                Limits {
                    request_bytes: 128 * 1024,
                    response_bytes: 128 * 1024,
                    ..Default::default()
                },
                SendProgress::default(),
            )
            .await?;
        if !response.status.is_success() {
            return Err(Outcome::TargetUnavailable.into());
        }
        Ok(response.body.to_vec())
    }
    pub fn contains(&self, space: SpaceId, hash: [u8; 32]) -> bool {
        self.chunks
            .lock()
            .unwrap()
            .keys()
            .any(|(s, h, _)| *s == space && *h == hash)
    }
    pub fn corrupt(&self, space: SpaceId, hash: [u8; 32], index: u32) {
        self.chunks
            .lock()
            .unwrap()
            .get_mut(&(space, hash, index))
            .unwrap()[0] ^= 1;
    }
    pub fn has_plaintext(&self, text: &[u8]) -> bool {
        self.chunks
            .lock()
            .unwrap()
            .values()
            .any(|v| v.windows(text.len()).any(|w| w == text))
    }
    pub fn reads(&self) -> usize {
        self.gets.load(std::sync::atomic::Ordering::Relaxed)
    }
}
impl BlobTransport for Blobs {
    async fn publication(
        &self,
        space: SpaceId,
    ) -> Result<rtk_proto::Signed<rtk_proto::files::SequencerKey>> {
        let key = rtk_proto::files::SequencerKey {
            space,
            generation: rtk_types::Generation(1),
            broker: rtk_proto::BrokerId::from_key(&self.broker.verifying_key()),
            public: rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(88))
                .public_key(),
            starts: rtk_types::Timestamp::UNIX_EPOCH,
            expires: rtk_types::Timestamp::from_millis(u64::MAX),
        };
        Ok(rtk_proto::Signed::sign(key, &self.broker)?)
    }
    async fn seal(&self, space: SpaceId, hash: [u8; 32], count: u32) -> Result<()> {
        let chunks = self.chunks.lock().unwrap();
        let mut digest = rtk_crypto::Sha256Stream::new();
        for index in 0..count {
            digest.update(
                chunks
                    .get(&(space, hash, index))
                    .ok_or(rtk_sdk::SdkError::Outcome(Outcome::NotFound))?,
            );
        }
        if digest.finish() != hash {
            return Err(Outcome::DecryptFailed.into());
        }
        Ok(())
    }
    async fn put(
        &self,
        space: SpaceId,
        hash: [u8; 32],
        index: u32,
        ciphertext: Vec<u8>,
    ) -> Result<()> {
        self.call("put", space, hash, index, ciphertext).await?;
        Ok(())
    }
    async fn get_for(
        &self,
        message: MessageRef,
        hash: [u8; 32],
        index: u32,
    ) -> rtk_sdk::Result<Vec<u8>> {
        self.get(message.space, hash, index).await
    }
    async fn get(&self, space: SpaceId, hash: [u8; 32], index: u32) -> Result<Vec<u8>> {
        self.gets.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.call("get", space, hash, index, Vec::new()).await
    }
    async fn delete(&self, space: SpaceId, hash: [u8; 32], _: MessageRef) -> Result<()> {
        if self
            .held_deletes
            .fetch_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| n.checked_sub(1),
            )
            .is_ok()
        {
            return Err(Outcome::BurnConflictsRetentionFloor.into());
        }
        self.call("delete", space, hash, 0, Vec::new()).await?;
        Ok(())
    }
}
impl Drop for Blobs {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}
