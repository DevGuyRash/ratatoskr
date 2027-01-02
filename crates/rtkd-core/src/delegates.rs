//! PRD §12.5: the delegates this daemon serves on its own machine. Each has a token of its own in
//! a registry of its own, so the token opens nothing that is meant for the daemon's clients, and
//! signs every request with a key only it holds. A delegate whose program the daemon started in
//! the sandbox is D1 and reaches the daemon only through a listener inside that sandbox. Every
//! other one is D2.
use crate::{Error, Result, endpoint::EndpointRuntime, ops::DispatchContext};
use rtk_env::log::{Step, note};
use rtk_sdk::{DelegateEnd, LocalDelegate};
use rtk_types::{HasOutcome, Outcome, PrincipalId, Timestamp};
use rtk_webhooks::http_signatures::{HolderKey, Policy, Proof, ReplayCache, Request, sign, verify};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use zeroize::Zeroizing;

/// The environment variable that names a delegate's credential file.
pub const CREDENTIAL_ENV: &str = "RTK_CREDENTIAL_FILE";
/// Live delegates of one agent.
const MAX_LIVE: usize = 32;
/// How many finished programs keep their exit code and the end of their output.
const MAX_FINISHED: usize = 32;
/// Requests a delegate can make within one signature window.
const REPLAY_ENTRIES: usize = 16 * 1024;
/// Uses of secrets one delegate has under way. They outlive its connections, so those bound none.
const MAX_USES: usize = 8;
const PROOF_WINDOW: rtk_types::DurationMs = rtk_types::DurationMs::from_secs(60);

/// Where a delegate's requests go.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum DelegateRoute {
    /// The daemon's own socket.
    Socket(PathBuf),
    /// The listener inside the delegate's sandbox.
    Loopback(SocketAddr),
}

/// What a delegate is given: where to go, the token that names it and the key it signs with.
/// Neither Debug nor Clone, and wiped when dropped.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateCredential {
    pub route: DelegateRoute,
    #[serde(with = "private_text")]
    authorization: Zeroizing<String>,
    #[serde(with = "private_text")]
    key: Zeroizing<String>,
}

/// A credential file is the one place these are written.
mod private_text {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;
    pub fn serialize<S: Serializer>(
        text: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(text)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

impl DelegateCredential {
    /// Read the private file [`CREDENTIAL_ENV`] names.
    pub fn read(path: &Path) -> Result<Self> {
        use std::io::Read;
        let mut text = Zeroizing::new(String::with_capacity(4096));
        rtk_crypto::private_fs::open(path)?
            .take(4096)
            .read_to_string(&mut text)?;
        serde_json::from_str(&text).map_err(|_| Error::malformed("delegate credential"))
    }
    pub fn authorization(&self) -> &str {
        &self.authorization
    }
    pub fn signer(&self) -> Result<DelegateSigner> {
        let mut seed = Zeroizing::new([0; 32]);
        if self.key.len() != 2 * seed.len() {
            return Err(Error::malformed("delegate key"));
        }
        data_encoding::HEXLOWER
            .decode_mut(self.key.as_bytes(), &mut *seed)
            .map_err(|_| Error::malformed("delegate key"))?;
        Ok(DelegateSigner(HolderKey::from_seed(seed)))
    }
}

/// Signs a delegate's requests (RFC 9421), so that its token alone is worth nothing.
pub struct DelegateSigner(HolderKey);
impl DelegateSigner {
    /// Sign a POST of `body` whose headers already carry `Host` and `Authorization`.
    pub fn sign(&self, path: &str, headers: &mut http::HeaderMap, body: &[u8]) -> Result<()> {
        let now = rtk_env::Clock::now(&rtk_env::SystemClock);
        let mut nonce = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
        let proof: Proof = sign(
            &Request {
                method: &http::Method::POST,
                uri: &absolute(headers, path)?,
                headers,
                body,
            },
            &self.0,
            KEY_ID,
            &data_encoding::HEXLOWER.encode(&nonce),
            now,
            now.saturating_add(PROOF_WINDOW),
        )
        .map_err(crate::ops::domain)?;
        proof.insert_into(headers).map_err(crate::ops::domain)
    }
}
/// The token already names the delegate, so the key needs no name of its own.
const KEY_ID: &str = "delegate";

/// The address a request was sent to, as both ends see it.
fn absolute(headers: &http::HeaderMap, path: &str) -> Result<http::Uri> {
    let host = headers
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| Error::malformed("request host"))?;
    format!("http://{host}{path}")
        .parse()
        .map_err(|_| Error::malformed("request address"))
}

impl Live {
    /// Whether the launcher holds this delegate's program (§12.5, D1).
    pub(crate) fn is_confined(&self) -> bool {
        self.confined
    }

    /// `context`, as what this delegate asks for is judged there: by the construction it runs in
    /// (§12.5, §17.5), whatever its parent's is.
    pub(crate) fn asking(&self, context: Arc<DispatchContext>) -> Arc<DispatchContext> {
        let mut asked = (*context).clone();
        if self.confined {
            asked.classes.enforcement = rtk_types::EnforcementClass::X2;
            asked.classes.custodian = rtk_types::CustodianClass::Sc2;
        } else if crate::custody::Confined::of(&asked.classes).is_some() || context.in_containers()
        {
            asked.classes.enforcement = rtk_types::EnforcementClass::X0;
            asked.classes.custodian = rtk_types::CustodianClass::Sc3;
        }
        Arc::new(asked)
    }
}

/// A delegate that can act now.
pub struct Live {
    pub delegate: LocalDelegate,
    /// The daemon as its parent sees it: the parent's endpoint and gate.
    pub(crate) parent: Arc<DispatchContext>,
    pub(crate) endpoint: Arc<EndpointRuntime>,
    token: rtk_ipc::TokenId,
    /// D1: only requests that come through its own listener are its own.
    confined: bool,
    replay: Mutex<ReplayCache>,
    uses: Arc<tokio::sync::Semaphore>,
    pub(crate) credential_file: Option<PathBuf>,
    pub(crate) isolation_unavailable: Option<String>,
    /// Cancelled when it can no longer act. Its connections close with it.
    pub ended: CancellationToken,
    /// Cancelled when its process is gone too.
    gone: CancellationToken,
}

/// How a program the daemon started ended.
#[derive(Clone)]
pub(crate) struct Finished {
    pub exit: Option<i32>,
    pub output: String,
}

/// What comes from inside a D1 delegate's sandbox, for the local API to serve.
pub struct Door {
    pub live: Arc<Live>,
    pub connections: DoorConnections,
}
pub enum DoorConnections {
    #[cfg(target_os = "linux")]
    Listener {
        listener: std::net::TcpListener,
        /// The sandbox's first process, whose network namespace the listener is in.
        namespace_init: u32,
    },
    /// The streams of a machine that has no other way out.
    Machine(tokio::sync::mpsc::Receiver<tokio::io::DuplexStream>),
}

#[derive(Clone)]
pub struct Delegates(Arc<Inner>);
struct Inner {
    tokens: rtk_ipc::TokenRegistry,
    live: Mutex<BTreeMap<rtk_ipc::TokenId, Arc<Live>>>,
    finished: Mutex<Vec<(PrincipalId, Finished)>>,
    doors: tokio::sync::mpsc::Sender<Door>,
    opened: Mutex<Option<tokio::sync::mpsc::Receiver<Door>>>,
    tasks: TaskTracker,
    /// The daemon's state directory and its socket, once it serves.
    root: OnceLock<PathBuf>,
    socket: OnceLock<PathBuf>,
}
impl Default for Delegates {
    fn default() -> Self {
        let (doors, opened) = tokio::sync::mpsc::channel(MAX_LIVE);
        Self(Arc::new(Inner {
            tokens: Default::default(),
            live: Default::default(),
            finished: Default::default(),
            doors,
            opened: Mutex::new(Some(opened)),
            tasks: TaskTracker::new(),
            root: OnceLock::new(),
            socket: OnceLock::new(),
        }))
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Delegates {
    /// The local API at `socket` takes over the listeners of confined delegates. Only one does.
    pub fn serve(&self, socket: &Path) -> Option<tokio::sync::mpsc::Receiver<Door>> {
        let doors = locked(&self.0.opened).take()?;
        let _ = self.0.socket.set(socket.to_owned());
        Some(doors)
    }

    /// Where the daemon keeps what no confined program may reach.
    fn private_directories(&self) -> impl Iterator<Item = &Path> {
        let socket = self.0.socket.get().and_then(|socket| socket.parent());
        self.0
            .root
            .get()
            .map(PathBuf::as_path)
            .into_iter()
            .chain(socket)
    }

    /// The live delegate whose token this is, if the request came the way that delegate's
    /// requests come. Its signature is still to be checked.
    pub fn named(&self, authorization: &str, door: Option<&Arc<Live>>) -> Option<Arc<Live>> {
        let token = self.0.tokens.verify_authorization(authorization).ok()?;
        let live = locked(&self.0.live).get(&token)?.clone();
        let own_way = match door {
            Some(door) => Arc::ptr_eq(door, &live),
            None => !live.confined,
        };
        (own_way && live.active()).then_some(live)
    }

    pub(crate) fn of(
        &self,
        endpoint: &EndpointRuntime,
        principal: PrincipalId,
    ) -> Option<Arc<Live>> {
        locked(&self.0.live)
            .values()
            .find(|live| {
                live.delegate.principal == principal && live.endpoint.device() == endpoint.device()
            })
            .cloned()
    }
    pub(crate) fn finished(&self, principal: PrincipalId) -> Option<Finished> {
        locked(&self.0.finished)
            .iter()
            .find(|(of, _)| *of == principal)
            .map(|(_, finished)| finished.clone())
    }

    /// Take a delegate's token and connections away, then record why. The first half cannot fail.
    pub(crate) async fn end(&self, live: &Live, reason: DelegateEnd) -> Result<LocalDelegate> {
        self.0.tokens.revoke(live.token);
        locked(&self.0.live).remove(&live.token);
        live.ended.cancel();
        note!(
            Info,
            Step::Operator,
            "a delegate ended and can do nothing more",
            delegate = live.delegate.principal,
            expired = matches!(reason, DelegateEnd::Expired),
            revoked = matches!(reason, DelegateEnd::Revoked),
            halted = matches!(reason, DelegateEnd::Halted)
        );
        if let Some(file) = &live.credential_file
            && let Err(error) = std::fs::remove_file(file)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            note!(
                Warn,
                Step::Storage,
                "credential file of an ended delegate remains",
                delegate = live.delegate.principal,
                os_error = error.raw_os_error().unwrap_or_default()
            );
        }
        live.endpoint
            .endpoint()
            .end_local_delegate(live.delegate.principal, reason)
            .await
            .map_err(crate::ops::domain)
    }

    /// End every delegate of a parent that may no longer act itself.
    pub(crate) async fn end_all_of(&self, parent: PrincipalId) {
        let live: Vec<_> = locked(&self.0.live)
            .values()
            .filter(|live| live.endpoint.principal() == parent)
            .cloned()
            .collect();
        for live in live {
            self.record(&live, DelegateEnd::Revoked).await;
        }
    }

    /// Carry a delegate's use of a secret through, though the delegate ends or hangs up meanwhile:
    /// what the custodian did for it is always told to the space (§7.11 step 8).
    pub(crate) async fn carry_through<T: Send + 'static>(
        &self,
        live: &Live,
        using: impl Future<Output = Result<T>> + Send + 'static,
    ) -> Result<T> {
        let slot = live
            .uses
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::refused(Outcome::Overloaded, "a delegate's uses of secrets"))?;
        self.0
            .tasks
            .spawn(async move {
                let _slot = slot;
                using.await
            })
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "secret use task"))?
    }

    /// End a delegate and wait until its process is gone.
    pub(crate) async fn stop(&self, live: &Live, reason: DelegateEnd) -> Result<LocalDelegate> {
        let ended = self.end(live, reason).await;
        live.gone.cancelled().await;
        ended
    }

    /// Delegates live in memory only. Those of an earlier daemon ended with it, whether or not
    /// it could write that down.
    pub async fn open(
        &self,
        state_dir: &Path,
        owner: &EndpointRuntime,
        agents: &crate::api::AgentDirectory,
    ) -> Result<()> {
        let _ = self.0.root.set(state_dir.to_owned());
        Self::recover(owner).await?;
        for agent in agents.endpoints().await {
            Self::recover(&agent).await?;
        }
        Ok(())
    }
    async fn recover(endpoint: &EndpointRuntime) -> Result<()> {
        match std::fs::remove_dir_all(credential_directory(endpoint)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        for delegate in endpoint
            .endpoint()
            .local_delegates()
            .await
            .map_err(crate::ops::domain)?
        {
            if delegate.ended.is_none() {
                endpoint
                    .endpoint()
                    .end_local_delegate(delegate.principal, DelegateEnd::Stopped)
                    .await
                    .map_err(crate::ops::domain)?;
            }
        }
        Ok(())
    }

    /// End every delegate and wait until their processes are gone.
    pub async fn shutdown(&self) {
        // Closed first: a creation still under way sees it and ends its own delegate.
        self.0.tasks.close();
        let live: Vec<_> = locked(&self.0.live).values().cloned().collect();
        for live in live {
            self.record(&live, DelegateEnd::Stopped).await;
        }
        self.0.tasks.wait().await;
    }
}

impl Live {
    pub fn active(&self) -> bool {
        !self.ended.is_cancelled() && self.now() < self.delegate.scope.expires
    }
    /// Refuse what an ended delegate asked for while it still could.
    #[cfg(any(feature = "notify", all(any(unix, windows), feature = "egress-proxy")))]
    pub(crate) fn require_active(&self) -> Result<()> {
        if self.active() {
            Ok(())
        } else {
            Err(Error::denied("the delegate has ended"))
        }
    }
    /// The thread its uses of secrets are journaled in: the space's `main` one if it is among its
    /// own.
    #[cfg(any(feature = "notify", all(any(unix, windows), feature = "egress-proxy")))]
    pub(crate) fn journal_thread(&self, main: rtk_types::ThreadId) -> rtk_types::ThreadId {
        let threads = &self.delegate.scope.threads;
        if threads.contains(&main) {
            main
        } else {
            threads.first().copied().unwrap_or(main)
        }
    }
    /// Changes at the parent's endpoint, a message that arrives among them.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.endpoint.endpoint().changes()
    }
    fn now(&self) -> Timestamp {
        self.endpoint.endpoint().now()
    }
    /// Whether the delegate itself made this request, and made it once.
    pub fn signed(&self, parts: &http::request::Parts, body: &[u8]) -> bool {
        let Ok(uri) = absolute(&parts.headers, parts.uri.path()) else {
            return false;
        };
        let Ok(key) =
            rtk_webhooks::Ed25519VerifyingKey::from_bytes(&self.delegate.holder.to_bytes())
        else {
            return false;
        };
        verify(
            &Request {
                method: &parts.method,
                uri: &uri,
                headers: &parts.headers,
                body,
            },
            KEY_ID,
            key,
            Policy::default(),
            &mut locked(&self.replay),
            rtk_env::Clock::now(&rtk_env::SystemClock),
        )
        .is_ok()
    }
}

fn credential_directory(endpoint: &EndpointRuntime) -> PathBuf {
    endpoint.state_directory().join("delegates")
}

/// What a new delegate is to be.
pub(crate) struct Plan {
    pub scope: rtk_sdk::DelegateScope,
    /// The program to confine, or none to hand the credential to the caller.
    pub program: Option<rtk_api::dto::DelegateProgram>,
}

impl Delegates {
    /// Create a delegate of the endpoint `parent` acts for, of the class the environment earns.
    /// It is finished even when the caller stops waiting, so that no half-made delegate is left.
    pub(crate) async fn create(
        &self,
        parent: Arc<DispatchContext>,
        plan: Plan,
    ) -> Result<Arc<Live>> {
        let delegates = self.clone();
        self.0
            .tasks
            .spawn(async move { delegates.make(parent, plan).await })
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "delegate creation task"))?
    }
    async fn make(&self, parent: Arc<DispatchContext>, plan: Plan) -> Result<Arc<Live>> {
        let endpoint = parent.endpoint()?;
        let socket = self
            .0
            .socket
            .get()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "local API"))?;
        let device = endpoint.device();
        let live = locked(&self.0.live)
            .values()
            .filter(|live| live.endpoint.device() == device)
            .count();
        if live >= MAX_LIVE {
            return Err(Error::refused(Outcome::Overloaded, "local delegates"));
        }
        let client = endpoint.sequencer().await?;
        client
            .refresh_authority()
            .await
            .map_err(crate::ops::domain)?;
        endpoint
            .endpoint()
            .check_delegate_scope(plan.scope.clone())
            .await
            .map_err(crate::ops::domain)?;
        let mut seed = Zeroizing::new([0; 32]);
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
        let key = Zeroizing::new(data_encoding::HEXLOWER.encode(&*seed));
        let holder = rtk_crypto::VerifyingKey::from_bytes(
            &HolderKey::from_seed(seed).public_key().to_bytes(),
        )
        .map_err(crate::ops::domain)?;

        let (cell, isolation_unavailable) = match plan.program {
            None => (None, None),
            Some(program) => match cell::confine(program, &parent).await {
                Ok(cell) => (Some(cell), None),
                Err(Unavailable::Isolation(reason)) => (None, Some(reason)),
                Err(Unavailable::Refused(error)) => return Err(error),
            },
        };
        // The credential file is this account's. An installed service serves another one (§17.5).
        if cell.is_none()
            && parent
                .caller
                .is_some_and(|caller| caller.uid != rtk_ipc::current_user_id())
        {
            return Err(Error::absent(
                "an installed service hands no credential to another account",
            ));
        }
        let class = cell
            .as_ref()
            .map_or(rtk_types::DelegateClass::D2, |cell| cell.class());
        let door = cell.as_ref().map(|cell| cell.address()).transpose()?;
        let (delegate, publication) = endpoint
            .endpoint()
            .create_declared_delegate(holder, class, plan.scope)
            .await
            .map_err(crate::ops::domain)?;
        let admission = async {
            if let Some(outbox) = publication {
                client
                    .wait_accepted(outbox, std::time::Duration::from_secs(30))
                    .await
                    .map_err(crate::ops::domain)?;
            }
            endpoint
                .endpoint()
                .check_local_delegate(delegate.principal)
                .await
                .map_err(crate::ops::domain)?;
            self.0
                .tokens
                .mint(&mut rand_core::OsRng)
                .map_err(Error::from)
        }
        .await;
        let token = match admission {
            Ok(token) => token,
            Err(error) => {
                endpoint
                    .endpoint()
                    .end_local_delegate(delegate.principal, DelegateEnd::Stopped)
                    .await
                    .map_err(crate::ops::domain)?;
                return Err(error);
            }
        };
        let live = Arc::new(Live {
            credential_file: cell.is_none().then(|| {
                credential_directory(&endpoint)
                    .join(format!("{}.json", delegate.principal.to_bare_string()))
            }),
            delegate,
            endpoint,
            token: token.id(),
            confined: cell.is_some(),
            replay: Mutex::new(ReplayCache::new(REPLAY_ENTRIES).map_err(crate::ops::domain)?),
            uses: Arc::new(tokio::sync::Semaphore::new(MAX_USES)),
            isolation_unavailable,
            ended: CancellationToken::new(),
            gone: CancellationToken::new(),
            parent,
        });
        locked(&self.0.live).insert(live.token, live.clone());
        // Whoever revoked the agent or stopped the daemon meanwhile did not see this delegate yet.
        let revoked = live
            .parent
            .caller
            .is_some_and(|caller| !live.parent.tokens.is_active(caller.token));
        if revoked || self.0.tasks.is_closed() {
            live.gone.cancel();
            let (reason, error) = if revoked {
                (DelegateEnd::Revoked, Error::denied("the agent was revoked"))
            } else {
                (
                    DelegateEnd::Stopped,
                    Error::refused(Outcome::TargetUnavailable, "the daemon is stopping"),
                )
            };
            self.end(&live, reason).await?;
            return Err(error);
        }
        let credential = |route| DelegateCredential {
            route,
            authorization: Zeroizing::new(token.authorization_header().as_str().to_owned()),
            key: key.clone(),
        };
        let handed_over = match cell.zip(door) {
            Some((cell, door)) => {
                let credential = credential(DelegateRoute::Loopback(door));
                self.start(live.clone(), cell, credential).await
            }
            None => hand_out(&live, &credential(DelegateRoute::Socket(socket.clone())))
                .map(|()| self.watch(live.clone())),
        };
        if let Err(error) = handed_over {
            live.gone.cancel();
            self.end(&live, DelegateEnd::Stopped).await?;
            return Err(error);
        }
        Ok(live)
    }

    /// End a D2 delegate at its expiry. Its process is the caller's.
    fn watch(&self, live: Arc<Live>) {
        let delegates = self.clone();
        live.gone.cancel();
        self.0.tasks.spawn(async move {
            tokio::select! {
                () = live.ended.cancelled() => {}
                () = expiry(&live) => delegates.record(&live, DelegateEnd::Expired).await,
            }
        });
    }

    async fn record(&self, live: &Live, reason: DelegateEnd) {
        if let Err(error) = self.end(live, reason).await {
            note!(
                Warn,
                Step::Operator,
                "end of a delegate not recorded",
                delegate = live.delegate.principal,
                outcome = error.outcome()
            );
        }
    }
}

/// Wait for the delegate's expiry on this machine's clock, which may be set while we wait.
async fn expiry(live: &Live) {
    loop {
        let left = live
            .delegate
            .scope
            .expires
            .saturating_since(live.now())
            .as_millis();
        if left == 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(left.min(30_000))).await;
    }
}

/// Write the credential where only this user can read it.
fn hand_out(live: &Live, credential: &DelegateCredential) -> Result<()> {
    use std::io::Write;
    let path = live
        .credential_file
        .as_ref()
        .ok_or_else(|| Error::malformed("delegate credential file"))?;
    if let Some(directory) = path.parent() {
        rtk_ipc::ensure_secure_socket_dir(directory)?;
    }
    let text = encode(credential)?;
    let mut file = rtk_crypto::private_fs::create(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}
fn encode(credential: &DelegateCredential) -> Result<Zeroizing<String>> {
    serde_json::to_string(credential)
        .map(Zeroizing::new)
        .map_err(|_| Error::malformed("delegate credential"))
}

#[cfg(target_os = "linux")]
mod cell;
#[cfg(target_os = "linux")]
pub use cell::peer_uid;
#[cfg(not(target_os = "linux"))]
#[path = "delegates/machine.rs"]
mod cell;

/// Why a program was not confined.
enum Unavailable {
    /// This machine cannot build the sandbox, so the delegate is D2.
    Isolation(String),
    /// The program or its workspace is no good in any class.
    Refused(Error),
}
impl From<Error> for Unavailable {
    fn from(error: Error) -> Self {
        Self::Refused(error)
    }
}

const CREDENTIAL_FILE: &str = "rtk-credential.json";
/// How much of the end of a program's output is kept for the parent.
const OUTPUT: usize = 64 * 1024;
/// How long the last of a program's output may take after it ended.
const LAST_OUTPUT: std::time::Duration = std::time::Duration::from_millis(200);

/// What a confined program is given before it starts.
fn bootstrap(
    programs: &str,
    home: Option<&str>,
    credential: &DelegateCredential,
) -> Result<crate::sandbox::ToolBootstrap> {
    Ok(crate::sandbox::ToolBootstrap {
        environment: [
            ("PATH", programs),
            ("LANG", "C.UTF-8"),
            ("HOME", home.unwrap_or("/tmp")),
            (CREDENTIAL_ENV, &format!("/tmp/{CREDENTIAL_FILE}")),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .into(),
        files: [(CREDENTIAL_FILE.to_owned(), encode(credential)?.to_string())].into(),
        input: None,
    })
}

/// A confined program that runs.
trait Running: Send + 'static {
    /// How it ended, once it has.
    fn ended(&mut self) -> Result<Option<Option<i32>>>;
    /// End it and everything it started.
    fn stop(self) -> impl Future<Output = Result<()>> + Send;
}

impl Delegates {
    /// What the sandbox keeps away must not come back in through the workspace.
    fn check_workspace(&self, workspace: &Path) -> Result<()> {
        for kept in self.private_directories() {
            let kept = rtk_crypto::private_fs::canonical(kept)?;
            if kept.starts_with(workspace) || workspace.starts_with(&kept) {
                return Err(Error::denied("the workspace holds the daemon's own state"));
            }
        }
        Ok(())
    }
    /// Have the local API serve what comes from inside the delegate's sandbox.
    fn admit(&self, live: &Arc<Live>, connections: DoorConnections) -> Result<()> {
        self.0
            .doors
            .try_send(Door {
                live: live.clone(),
                connections,
            })
            .map_err(|_| Error::refused(Outcome::TargetUnavailable, "local API"))
    }
    /// Stay with a program until it or its delegate has ended, and keep the end of its output.
    fn attend(
        &self,
        live: Arc<Live>,
        mut gate: impl tokio::io::AsyncRead + Unpin + Send + 'static,
        mut program: impl Running,
    ) {
        use tokio::io::AsyncReadExt;
        let delegates = self.clone();
        self.0.tasks.spawn(async move {
            let mut output = Vec::new();
            let mut buffer = vec![0; 8192];
            let mut open = true;
            let mut exit = None;
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
            let expiry = expiry(&live);
            tokio::pin!(expiry);
            let halt = live
                .endpoint
                .endpoint()
                .execution_stopped([live.delegate.scope.space].into());
            tokio::pin!(halt);
            let reason = loop {
                tokio::select! {
                    biased;
                    () = live.ended.cancelled() => break None,
                    () = &mut expiry => break Some(DelegateEnd::Expired),
                    () = &mut halt => break Some(DelegateEnd::Halted),
                    read = gate.read(&mut buffer), if open => match read {
                        Ok(0) | Err(_) => open = false,
                        Ok(length) => keep_end(&mut output, &buffer[..length]),
                    },
                    _ = tick.tick() => match program.ended() {
                        Ok(None) => {}
                        Ok(Some(code)) => {
                            exit = code;
                            break Some(DelegateEnd::Exited);
                        }
                        Err(_) => break Some(DelegateEnd::Exited),
                    },
                }
            };
            while open
                && let Ok(Ok(length)) =
                    tokio::time::timeout(LAST_OUTPUT, gate.read(&mut buffer)).await
                && length > 0
                && !live.ended.is_cancelled()
            {
                keep_end(&mut output, &buffer[..length]);
            }
            {
                let mut finished = locked(&delegates.0.finished);
                if finished.len() >= MAX_FINISHED {
                    finished.remove(0);
                }
                finished.push((
                    live.delegate.principal,
                    Finished {
                        exit,
                        output: String::from_utf8_lossy(&output).into_owned(),
                    },
                ));
            }
            if let Some(reason) = reason {
                delegates.record(&live, reason).await;
            }
            if program.stop().await.is_err() {
                note!(
                    Warn,
                    Step::Process,
                    "delegate process did not stop cleanly",
                    delegate = live.delegate.principal
                );
            }
            live.gone.cancel();
        });
    }
}

fn keep_end(output: &mut Vec<u8>, more: &[u8]) {
    output.extend_from_slice(more);
    if output.len() > OUTPUT {
        output.drain(..output.len() - OUTPUT);
    }
}
