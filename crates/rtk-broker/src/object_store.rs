//! The object-store journals (PRD §19, §25 C3): an S3-compatible store reached through
//! `rtk-net`, each request signed with a credential this process reads from a private file.
//! The conditional-write protocol, the compliance locks and the qualification rules belong to
//! [`rtk_store::ObjectJournalStore`].

use std::future::Future;
use std::io::Read;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use http::{Request, Response};
use rtk_env::Clock;
use rtk_env::log::{Step, note};
use rtk_net::sigv4;
use rtk_store::{
    JournalKind, JournalStore, ObjectJournalDeployment, ObjectJournalStore, ObjectKey, StoreError,
};
use zeroize::Zeroizing;

use crate::config::{BrokerConfig, ObjectStoreConfig};
use crate::error::{BrokerError, BrokerResult};
use crate::keys::BrokerKeys;

/// Three fields of at most 128, 256 and 16 384 bytes, their separators and a final newline.
const MAX_CREDENTIALS: u64 = 17 * 1024;

type ObjectSecret = Zeroizing<[u8; 32]>;
type Reply = Pin<Box<dyn Future<Output = Result<Response<Vec<u8>>, StoreError>> + Send>>;

struct Client {
    network: rtk_net::Network,
    region: String,
    credentials: PathBuf,
    clock: Arc<dyn Clock>,
    /// Reads the credential and signs, off the async executor.
    pool: rtk_crypto::ComputePool,
}

/// Read the credential file: the access-key ID, the secret access key and an optional session
/// token, one per line. It is read for each request, so a rotated credential needs no restart.
fn read_credentials(path: &std::path::Path) -> Option<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_CREDENTIALS as usize + 1));
    rtk_crypto::private_fs::open(path)
        .ok()?
        .take(MAX_CREDENTIALS + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    let end = bytes.trim_ascii_end().len();
    bytes.truncate(end);
    Some(bytes)
}

/// The content of a private credentials file that requests can be signed with, for whoever sets a
/// broker up. The refusal names what is expected and nothing of what was found.
pub fn object_store_credentials(path: &std::path::Path) -> BrokerResult<Zeroizing<Vec<u8>>> {
    read_credentials(path)
        .filter(|value| sigv4::Credentials::parse(value).is_ok())
        .ok_or_else(|| {
            BrokerError::Config(
                "object store: expected a private credentials file holding the access-key ID, the \
                 secret access key and an optional session token, one per line"
                    .into(),
            )
        })
}

/// Where the seed lies that the keys of these journals come from, if it is still there.
pub(crate) fn seed_directory(config: &BrokerConfig) -> Option<&std::path::Path> {
    let former = config
        .state
        .successor
        .and(config.state.former_seed.as_deref());
    std::iter::once(config.state.dir.as_path())
        .chain(former)
        .find(|dir| crate::keys::has_seed(dir))
}

/// The secret the keys of both journals are derived from: the cluster's key file, or this
/// broker's seed.
fn master_key(
    config: &BrokerConfig,
    store: &ObjectStoreConfig,
    restored: bool,
) -> BrokerResult<ObjectSecret> {
    let Some(path) = &store.key else {
        if config.state.successor.is_some()
            && let Some(dir) = seed_directory(config)
        {
            // The journals outlive the server that began them, and keep its key (§18.4).
            return Ok(BrokerKeys::load(dir, crate::launch::KT_KEY_NAME)?
                .object_journal()
                .clone());
        }
        if restored && !crate::keys::has_seed(&config.state.dir) {
            // A new seed would call everything in the journals forged.
            return Err(BrokerError::Config(format!(
                "{} holds no broker.seed: a restore needs the one that the journals were written \
                 with, from the copy kept apart from the disk",
                config.state.dir.display()
            )));
        }
        let keys = BrokerKeys::load_or_create(&config.state.dir, crate::launch::KT_KEY_NAME)?;
        return Ok(keys.object_journal().clone());
    };
    let path = config.state_path(path);
    let read = || {
        let mut text = Zeroizing::new(Vec::with_capacity(67));
        rtk_crypto::private_fs::open(&path)
            .ok()?
            .take(67)
            .read_to_end(&mut text)
            .ok()?;
        let mut key = Zeroizing::new([0; 32]);
        let digits = text.trim_ascii_end();
        if digits.len() != 64 {
            return None;
        }
        data_encoding::HEXLOWER_PERMISSIVE
            .decode_mut(digits, key.as_mut())
            .ok()?;
        Some(key)
    };
    read().ok_or_else(|| {
        BrokerError::Config(format!(
            "object store: expected a private file with 64 hex digits at {}. {}",
            path.display(),
            crate::config::MAKE_KEY
        ))
    })
}

impl Client {
    /// `Unavailable` when nothing was sent; `CommitUnknown` once the store may have the request.
    async fn send(
        self: Arc<Self>,
        request: Request<Vec<u8>>,
    ) -> Result<Response<Vec<u8>>, StoreError> {
        let client = self.clone();
        let signed = self
            .pool
            .submit(move || client.sign(request))
            .map_err(|_| StoreError::Unavailable)?
            .await
            .map_err(|_| StoreError::Unavailable)??;
        let limits = rtk_net::Limits {
            request_bytes: rtk_store::MAX_OBJECT_BYTES,
            response_bytes: rtk_store::MAX_OBJECT_BYTES,
            ..Default::default()
        };
        let received = self
            .network
            .send(signed, limits, rtk_net::SendProgress::default())
            .await
            .map_err(|error| {
                note!(
                    Warn,
                    Step::Storage,
                    "object store request failed",
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                if error.is_pre_send() {
                    StoreError::Unavailable
                } else {
                    StoreError::CommitUnknown
                }
            })?;
        if !received.status.is_success()
            && !matches!(
                received.status,
                http::StatusCode::NOT_FOUND | http::StatusCode::PRECONDITION_FAILED
            )
        {
            note!(
                Warn,
                Step::Storage,
                "object store refused a request",
                status = received.status.as_u16()
            );
        }
        let mut response = Response::new(received.body.to_vec());
        *response.status_mut() = received.status;
        *response.headers_mut() = received.headers;
        Ok(response)
    }

    fn sign(&self, request: Request<Vec<u8>>) -> Result<rtk_net::HttpRequest, StoreError> {
        let (parts, body) = request.into_parts();
        let destination = rtk_net::Destination::parse(&parts.uri.to_string())
            .map_err(|_| StoreError::Unavailable)?;
        let value = read_credentials(&self.credentials).ok_or(StoreError::Unavailable)?;
        let credentials = sigv4::Credentials::parse(&value).map_err(|_| StoreError::Unavailable)?;
        let mut headers = parts.headers;
        let added = sigv4::sign(
            &credentials,
            &sigv4::Scope {
                region: &self.region,
                service: "s3",
                at: self.clock.now(),
            },
            &parts.method,
            &destination,
            &headers,
            &body,
        )
        .map_err(|_| StoreError::Unavailable)?;
        headers.extend(added);
        Ok(rtk_net::HttpRequest {
            method: parts.method,
            destination,
            headers,
            body: Zeroizing::new(body),
        })
    }
}

/// A running server follows pending positions in the shared primary. Offline
/// restore opens the same journals without needing the primary to exist yet.
pub(crate) async fn serving_journals(
    config: &BrokerConfig,
    store: &ObjectStoreConfig,
    index: Arc<dyn rtk_store::ObjectJournalIndex>,
    restored: bool,
    clock: Arc<dyn Clock>,
) -> BrokerResult<[BrokerResult<impl JournalStore + Clone + 'static>; 2]> {
    let [authority, evidence] = journals(config, store, restored, clock).await?;
    Ok([
        authority.map(|store| store.with_index(JournalKind::Authority, index.clone())),
        evidence.map(|store| store.with_index(JournalKind::Evidence, index)),
    ])
}

/// Open the authority and the execution-evidence journal. Each start probes the store's
/// conditional writes and its compliance lock, so a store that cannot be independent stops the
/// broker here instead of at the next restore.
pub(crate) async fn journals(
    config: &BrokerConfig,
    store: &ObjectStoreConfig,
    restored: bool,
    clock: Arc<dyn Clock>,
) -> BrokerResult<
    [BrokerResult<
        ObjectJournalStore<impl Fn(Request<Vec<u8>>) -> Reply + Clone + Send + Sync + use<>>,
    >; 2],
> {
    let ca = match &store.ca {
        Some(path) => crate::launch::certificates(
            &crate::launch::read(&config.state_path(path))?,
            "object store CA certificate",
        )?
        .into_iter()
        .map(|certificate| certificate.as_ref().to_vec())
        .collect(),
        None => Vec::new(),
    };
    let origin = rtk_net::Destination::parse(&store.endpoint)
        .map_err(|_| BrokerError::Config("the object store endpoint must be an https URL".into()))?
        .origin()
        .as_str()
        .to_owned();
    let internal = if store.addresses.is_empty() {
        Vec::new()
    } else {
        vec![(origin, store.addresses.clone())]
    };
    let network = rtk_net::Network::https(
        std::slice::from_ref(&store.endpoint),
        &ca,
        &internal,
        clock.clone(),
    )
    .map_err(|error| BrokerError::Config(format!("object store: {error}")))?;
    let credentials = config.state_path(&store.credentials);
    object_store_credentials(&credentials)?;
    let client = Arc::new(Client {
        network,
        region: store.region.clone(),
        credentials,
        clock: clock.clone(),
        pool: rtk_crypto::ComputePool::new(
            std::num::NonZeroUsize::MIN,
            std::num::NonZeroUsize::new(config.limits.compute_queue)
                .unwrap_or(std::num::NonZeroUsize::MIN),
        )
        .map_err(|_| BrokerError::Config("object store worker unavailable".into()))?,
    });
    let deployment = ObjectJournalDeployment {
        primary: store.primary.clone(),
        journal: store.journal.clone(),
        synchronous_ack_domains: store.synchronous_ack_domains.clone(),
        backup_retention_days: config.operator.backup_retention_days.ok_or_else(|| {
            BrokerError::Config(
                "an object-store journal needs operator.backup_retention_days: its lock must \
                 outlast every backup"
                    .into(),
            )
        })?,
        compliance_retention_days: store.retention_days,
    };
    let endpoint = store.endpoint.trim_end_matches('/');
    let master = master_key(config, store, restored)?;
    let open = |name: &str| {
        let key = ObjectKey::new(Zeroizing::new(rtk_crypto::hmac_sha256(
            master.as_slice(),
            name.as_bytes(),
        )));
        let client = client.clone();
        let transport = move |request| -> Reply { Box::pin(client.clone().send(request)) };
        let endpoint = format!("{endpoint}/{name}");
        let deployment = deployment.clone();
        let clock = clock.clone();
        async move {
            ObjectJournalStore::new_independent(&endpoint, transport, key, deployment, clock)
                .await
                .map_err(|error| match error {
                    StoreError::Invalid(reason) => {
                        BrokerError::Config(format!("object store: {reason}"))
                    }
                    error => {
                        note!(
                            Error,
                            Step::Storage,
                            "the object store journal cannot be opened",
                            outcome = rtk_types::HasOutcome::outcome(&error)
                        );
                        BrokerError::from_outcome(&error)
                    }
                })
        }
    };
    Ok([
        open(JournalKind::Authority.name()).await,
        open(JournalKind::Evidence.name()).await,
    ])
}
