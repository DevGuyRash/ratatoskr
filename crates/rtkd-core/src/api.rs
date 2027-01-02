//! HTTP/1.1 + JSON and SSE over credential-checked local IPC (§17.5, §4.9).
//!
//! This module owns transport, authentication, bounds and response-contract validation. The
//! executor owns domain decisions. It receives the registry's exhaustive typed request, never
//! unparsed JSON. One owned connection task per peer; streams do not spawn producer tasks.
use crate::{
    Error, Result,
    config::{LoopbackConfig, LoopbackDecision},
    delegates::{Delegates, Door, Live},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Path, Request, State},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bytes::Bytes;
use futures::stream;
use http::{HeaderMap, StatusCode, header};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rtk_api::{OperationId, dto::MAX_JSON_BYTES};
use rtk_ipc::{LoopbackHttpGuard, PeerListener, TokenId, TokenRegistry};
use rtk_types::{HasOutcome, Outcome};
use serde_json::Value;
use std::{
    future::Future,
    net::SocketAddr,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::watch, task::JoinSet};
use tokio_util::sync::CancellationToken;

pub mod mcp;

const MAX_CONNECTIONS: usize = 64;
/// Connections one confined delegate holds open at a time.
const MAX_DOOR_CONNECTIONS: usize = 16;
const REQUEST_DEADLINE: Duration = Duration::from_secs(60);
/// Leave time for authority, cell registration and ledger publication around
/// a veiled use. The gate learns the use class only after loading the policy.
pub fn secret_deadline(id: OperationId) -> Option<Duration> {
    matches!(id, OperationId::SecretUse | OperationId::Run)
        .then_some(rtk_custodian::cells::VEILED_USE_WAIT + Duration::from_secs(30))
}

/// A round trip to the organization's authority and time for the two clocks to agree.
pub const ENROLL_DEADLINE: Duration = Duration::from_secs(180);
/// A timeout leaves enrollment resumable even if the authority acted.
pub const ENROLL_TIMEOUT: &str =
    "Enrollment timed out. Repeat the same command on this machine to resume.";
const STREAM_HEARTBEAT: Duration = Duration::from_secs(10);

/// Authorized local account and per-client token. Local peers are kernel-checked; loopback
/// requests use the account authorized by the token, without claiming a TCP peer's OS UID.
/// Token identity scopes caller-owned resources and is never a principal assertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiCaller {
    pub uid: u32,
    pub token: TokenId,
    /// Browser code provenance, in addition to the enrolled device's own class. An executor
    /// must not weaken a host-trusting device classification when this field is absent.
    pub frontend: Option<crate::frontend::FrontendClass>,
    /// The kernel names root as the peer. Only an installed service admits it beside its
    /// operator (§17.5): whoever elevated is not one of the operator's agents.
    pub administrator: bool,
    /// The kernel names the account that the installation keeps for the person alone, which none of
    /// their agents runs under (§12.9).
    pub person: bool,
}

/// Whether the person's own account makes the call this task serves, on an installed service's
/// socket.
pub(crate) fn by_the_person() -> bool {
    CALLER.try_with(|caller| caller.person).unwrap_or(false)
}

/// Whether root itself makes the call this task serves, on an installed service's socket.
pub(crate) fn by_administrator() -> bool {
    CALLER
        .try_with(|caller| caller.administrator)
        .unwrap_or(false)
}

tokio::task_local! {
    /// Authenticated caller retained across an executor's asynchronous operation.
    pub(crate) static CALLER: ApiCaller;
    pub(crate) static TRANSFER_SCOPE: [u8; 32];
}

/// Bootstrap the first local client's token over an inherited private pipe. Both the caller
/// and daemon use the same fresh 32-byte seed; neither puts it in argv or TOML. Additional
/// clients can be minted by the embedding application through its retained TokenRegistry.
pub fn bootstrap_token(
    seed: zeroize::Zeroizing<[u8; 32]>,
) -> Result<(TokenRegistry, rtk_ipc::ClientToken)> {
    crate::supervisor::token_from_entropy(seed)
}

/// Mint a distinct credential for another local agent from the daemon-owned registry. The
/// caller supplies the cryptographic RNG; this helper never creates a hidden shared credential.
pub fn mint_agent_token(
    registry: &TokenRegistry,
    rng: &mut dyn rand_core::CryptoRngCore,
) -> Result<rtk_ipc::ClientToken> {
    registry.mint(rng).map_err(Error::from)
}

/// Revoke one agent credential. Revocation is idempotent and affects subsequent requests before
/// their operation is dispatched.
pub fn revoke_agent_token(registry: &TokenRegistry, token: rtk_ipc::TokenId) {
    registry.revoke(token);
}

/// The other agents of this installation (PRD §4.9, §17.5): each has its own token, device,
/// controllers and spaces, belongs to the org the owner's endpoint founded and uses its broker.
/// Registry entries bind transport credentials to endpoint identities, never a caller's
/// principal assertion. Only the bootstrap client administers these entries.
/// The 64-entry bound counts persisted identities, including revoked credentials: revocation
/// preserves the endpoint and its spaces so the owner can reissue a token for that principal.
#[derive(Clone, Default)]
pub struct AgentDirectory(Arc<tokio::sync::Mutex<AgentState>>);
#[derive(Default)]
struct AgentState {
    owner: Option<TokenId>,
    /// The endpoint whose installation these agents belong to.
    installation: Option<Arc<crate::endpoint::EndpointRuntime>>,
    agents: std::collections::BTreeMap<
        rtk_types::PrincipalId,
        (
            Option<TokenId>,
            Arc<crate::endpoint::EndpointRuntime>,
            PathBuf,
        ),
    >,
    /// What its user calls each of them, read once: a name file that goes missing later frees no
    /// name.
    names: std::collections::BTreeMap<rtk_types::PrincipalId, String>,
    /// Agents that could not open: the name, where it can be read, the directory and why.
    closed: Vec<(Option<String>, PathBuf, Outcome)>,
    /// Directories of agents that are open and have lost their name.
    unnamed: Vec<PathBuf>,
    /// Agents whose making stopped before they had an identity, by name. The next request for that
    /// name goes on there.
    unfinished: std::collections::BTreeMap<String, PathBuf>,
    /// Credentials lent to agent runs in progress. They live in memory and end with the run.
    runs: std::collections::BTreeMap<TokenId, RunBinding>,
}
impl AgentState {
    /// The agent its user calls `name`, if this installation has one. A name that a closed
    /// directory or two directories carry is refused, with their paths: nothing here picks one or
    /// lets a new agent pass for the one its user knows.
    fn named(&self, name: &str) -> Result<Option<Arc<crate::endpoint::EndpointRuntime>>> {
        let open: Vec<_> = self
            .names
            .iter()
            .filter(|(_, held)| *held == name)
            .filter_map(|(principal, _)| self.agents.get(principal))
            .collect();
        let closed: Vec<_> = self
            .closed
            .iter()
            .filter(|(held, ..)| held.as_deref() == Some(name))
            .collect();
        match (open.as_slice(), closed.as_slice()) {
            ([], []) => Ok(None),
            ([(_, runtime, _)], []) => Ok(Some(runtime.clone())),
            ([], [(_, directory, why)]) => Err(Error::Agents(format!(
                "the agent {name} could not open when the daemon started ({why}) and stays off. Nothing replaced it: its identity and conversations are in {}. Repair that directory and restart the daemon, or move it out of `agents` to give the name to a new agent",
                directory.display()
            ))),
            _ => {
                let directories = open
                    .iter()
                    .map(|(_, _, directory)| directory)
                    .chain(closed.iter().map(|(_, directory, _)| directory))
                    .map(|directory| directory.display().to_string())
                    .collect::<Vec<_>>();
                Err(Error::Agents(format!(
                    "more than one directory holds an agent called {name}: {}. Decide which one is yours, move the other out of `agents` and restart the daemon",
                    directories.join(", ")
                )))
            }
        }
    }
    /// Refuse a new name while an agent whose name is unknown could be the one that is meant.
    fn may_add(&self) -> Result<()> {
        let unknown = self
            .closed
            .iter()
            .filter(|(name, ..)| name.is_none())
            .map(|(_, directory, _)| directory)
            .chain(&self.unnamed)
            .next();
        match unknown {
            None => Ok(()),
            Some(directory) => Err(Error::Agents(format!(
                "the name of an agent of this installation cannot be read, so a new one could take its place: see {}. Repair it, or write its name into the file `name` there, or move the directory out of `agents`. Then restart the daemon",
                directory.display()
            ))),
        }
    }
}
/// The endpoint an activated run acts for, and the class the run really has (PRD §12.6).
#[derive(Clone)]
pub(crate) struct RunBinding {
    pub endpoint: Arc<crate::endpoint::EndpointRuntime>,
    pub state_dir: PathBuf,
    /// An early API call waits for the keeper's observation, without holding the directory lock.
    pub class: watch::Receiver<Option<rtk_adapters::activation::RunClass>>,
}

/// The most agents one installation holds.
const MAX_AGENTS: usize = 64;
/// Marks the directory of an agent that is still being made.
const UNFINISHED: &str = "unfinished";

/// The file that hands the owner's token to later commands of the same account, for as long as a
/// daemon that was asked to share it runs. It is as private as the key store beside it, which
/// every process of that account can read too (§4.9: a local token tells accounts apart, not the
/// intentions of processes that share one).
const SHARED_TOKEN: &str = "local-api.token";

/// Removes the shared token when the daemon that wrote it stops.
pub struct SharedToken(PathBuf);
impl SharedToken {
    /// Remove what a killed daemon left. One daemon owns a state directory, so whoever starts
    /// knows that no token found here is good.
    pub fn clear(state_dir: &FsPath) -> Result<()> {
        match std::fs::remove_file(state_dir.join(SHARED_TOKEN)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }
    pub fn publish(state_dir: &FsPath, token: &rtk_ipc::ClientToken) -> Result<Self> {
        use std::io::Write;
        let path = state_dir.join(SHARED_TOKEN);
        let mut file = rtk_crypto::private_fs::create(&path)?;
        file.write_all(token.authorization_header().as_str().as_bytes())?;
        Ok(Self(path))
    }
}
impl Drop for SharedToken {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
/// The owner's token of the daemon that shares `state_dir`, if one said it does.
pub fn shared_token(state_dir: &FsPath) -> Option<rtk_ipc::BearerToken> {
    use std::io::Read;
    let mut value = zeroize::Zeroizing::new(String::new());
    rtk_crypto::private_fs::open(state_dir.join(SHARED_TOKEN))
        .ok()?
        .take(4096)
        .read_to_string(&mut value)
        .ok()?;
    rtk_ipc::BearerToken::from_authorization(value).ok()
}

/// The directory of the agent its user calls `name` in the installation at `state_dir`.
pub fn agent_directory(state_dir: &FsPath, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(state_dir.join("agents"))
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find(|directory| agent_name(directory).as_deref() == Some(name))
}

/// The file in an agent's directory that holds the name its user calls it by on this machine.
const AGENT_NAME: &str = "name";
/// In the directory of an agent whose organization has not answered its enrollment yet.
pub(crate) fn agent_name(directory: &FsPath) -> Option<String> {
    std::fs::read_to_string(directory.join(AGENT_NAME)).ok()
}
/// Create `path` with `contents`, or leave it when it is there already, and put it on disk.
fn write_once(path: &FsPath, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    if path.try_exists()? {
        return Ok(());
    }
    let mut file = rtk_crypto::private_fs::create(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}
/// The ticket `owner` got as the parent of the agent that stopped halfway in `unfinished`, whose
/// device may have used it already, or a new one.
async fn parents_ticket(
    owner: &crate::endpoint::EndpointRuntime,
    unfinished: Option<&FsPath>,
) -> Result<rtk_sdk::TicketHandoff> {
    let held = match unfinished {
        Some(directory) => {
            zeroize::Zeroizing::new(std::fs::read_to_string(directory.join(UNFINISHED))?)
        }
        None => Default::default(),
    };
    if held.is_empty() {
        return crate::parent_ticket::for_agent(owner).await;
    }
    rtk_sdk::TicketHandoff::parse(&held).map_err(crate::ops::domain)
}
/// Tell the installation what its person calls `agent`: when it asks them something, they read that
/// name. Without it they read that it is an agent of theirs, and its ID.
async fn named(
    installation: &crate::endpoint::EndpointRuntime,
    agent: rtk_types::PrincipalId,
    name: &str,
) {
    if valid_agent_name(name)
        && let Err(error) = installation
            .endpoint()
            .name_own_agent(agent, name.to_owned())
            .await
    {
        rtk_env::log::failure(rtk_env::log::Step::Agent, &error.outcome());
    }
}
/// The local names of the agents of the installation in `state`, by the principal each one's own
/// identity names: a folder's name says nothing of who lives in it.
pub(crate) fn agent_names(
    state: &FsPath,
) -> std::collections::BTreeMap<rtk_types::PrincipalId, String> {
    named_agents(state)
        .map(|(public, name)| (public.identity.credential.statement.principal_id, name))
        .collect()
}

/// The local name of the agent whose device a workspace refers to.
pub fn agent_name_for_device(state: &FsPath, device: rtk_types::DeviceId) -> Option<String> {
    named_agents(state).find_map(|(public, name)| {
        (public.identity.certificate.statement.device == device).then_some(name)
    })
}

fn named_agents(
    state: &FsPath,
) -> impl Iterator<Item = (crate::endpoint::PublicBootstrap, String)> {
    std::fs::read_dir(state.join("agents"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = agent_name(&entry.path()).filter(|name| !name.is_empty())?;
            let public = std::fs::read(entry.path().join("endpoint-bootstrap.rce")).ok()?;
            Some((rtk_codec::from_slice(&public).ok()?, name))
        })
}
/// A local name is short, lower-case and free of anything a shell or a path would interpret.
pub fn valid_agent_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

// The wire prefix separator cannot appear in a Windows directory name.
// Keep existing Unix state paths and require the canonical spelling on reopen.
fn agent_directory_name(id: rtk_types::PrincipalId) -> String {
    if cfg!(windows) {
        id.to_string().replacen(':', "-", 1)
    } else {
        id.to_string()
    }
}

impl AgentState {
    /// Take in what is on disk for one agent. An agent with an identity is never removed and never
    /// replaced here, only opened or named:
    ///
    /// | identity | `name` | `unfinished` | at start | `up --agent NAME` |
    /// |---|---|---|---|---|
    /// | opens | readable | no | open | returns it |
    /// | opens | readable | yes | its making is completed, then open | returns it |
    /// | opens | missing or unreadable | any | open, name unknown | refuses every new name |
    /// | does not open | readable | any | closed | refuses that name |
    /// | does not open | missing or unreadable | any | closed, name unknown | refuses every new name |
    /// | gone (keys, state or identity) | readable | no | closed: it had one | refuses that name |
    /// | gone | readable | yes | left alone: it never had one | goes on in that directory |
    /// | gone | missing | yes | left alone: making it stopped before its name | makes a new one |
    /// | the directory is empty | | | left alone: nothing was begun | makes a new one |
    ///
    /// An empty `name` is an agent that was made without one. Two directories with one name are
    /// both opened, and the name is refused. A name file is on disk before any key is made, and the
    /// marker goes after everything else; if a power cut brings it back, completing again changes
    /// nothing.
    async fn reopen(
        &mut self,
        tokens: &TokenRegistry,
        directory: &FsPath,
        installation: &Arc<crate::endpoint::EndpointRuntime>,
    ) {
        if std::fs::read_dir(directory).is_ok_and(|mut entries| entries.next().is_none()) {
            return;
        }
        let name = match std::fs::read_to_string(directory.join(AGENT_NAME)) {
            Ok(name) => Some(name),
            Err(error) => {
                rtk_env::log::note!(
                    Error,
                    rtk_env::log::Step::Agent,
                    "agent name could not be read",
                    outcome = Outcome::Failed,
                    development_detail = rtk_env::log::causes(&error)
                );
                None
            }
        };
        match self.open_one(tokens, directory, installation).await {
            Ok((token, endpoint)) => {
                let principal = endpoint.principal();
                match name {
                    Some(name) => {
                        named(installation, principal, &name).await;
                        self.names.insert(principal, name);
                    }
                    None => self.unnamed.push(directory.to_owned()),
                }
                self.agents
                    .insert(principal, (token, endpoint, directory.to_owned()));
            }
            Err(error)
                if error.outcome() == Outcome::NotFound
                    && directory.join(UNFINISHED).try_exists().unwrap_or(false) =>
            {
                rtk_env::log::failure(rtk_env::log::Step::Agent, &Outcome::NotFound);
                if let Some(name) = name.filter(|name| !name.is_empty()) {
                    self.unfinished.insert(name, directory.to_owned());
                }
            }
            Err(error) => {
                rtk_env::log::failure(rtk_env::log::Step::Agent, &error.outcome());
                self.closed
                    .push((name, directory.to_owned(), error.outcome()));
            }
        }
    }
    async fn open_one(
        &self,
        tokens: &TokenRegistry,
        directory: &FsPath,
        installation: &Arc<crate::endpoint::EndpointRuntime>,
    ) -> Result<(Option<TokenId>, Arc<crate::endpoint::EndpointRuntime>)> {
        if !std::fs::symlink_metadata(directory)?.is_dir() {
            return Err(Error::denied("agent identity directory"));
        }
        if self.agents.len() >= MAX_AGENTS {
            return Err(Error::refused(Outcome::Overloaded, "local agents"));
        }
        let endpoint =
            crate::endpoint::EndpointRuntime::reopen_agent(directory, installation).await?;
        if self.agents.contains_key(&endpoint.principal()) {
            return Err(Error::denied("duplicate agent principal"));
        }
        let credential = endpoint
            .endpoint()
            .local_api_credential()
            .await
            .map_err(crate::ops::domain)?;
        let token = match credential {
            Some(value) => {
                Some(tokens.restore_issued(&rtk_ipc::BearerToken::from_authorization(value)?)?)
            }
            // Without the marker its credential was revoked, and it stays so.
            None if directory.join(UNFINISHED).try_exists()? => {
                Some(issue_credential(tokens, &endpoint).await?.id())
            }
            None => None,
        };
        finished(directory);
        Ok((token, Arc::new(endpoint)))
    }
}

/// Take the marker away: the agent in `directory` is complete. If this fails or does not reach the
/// disk, the next start completes it again.
fn finished(directory: &FsPath) {
    if let Err(error) = unmark(directory) {
        rtk_env::log::note!(
            Error,
            rtk_env::log::Step::Agent,
            "could not remove the agent marker",
            outcome = Outcome::Failed,
            development_detail = rtk_env::log::causes(&error)
        );
    }
}

fn unmark(directory: &FsPath) -> std::io::Result<()> {
    match std::fs::remove_file(directory.join(UNFINISHED)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed.and_then(|()| rtk_crypto::private_fs::sync_directory(directory)),
    }
}

/// Mint the credential of an agent and store it with the agent.
async fn issue_credential(
    tokens: &TokenRegistry,
    endpoint: &crate::endpoint::EndpointRuntime,
) -> Result<rtk_ipc::ClientToken> {
    let token = mint_agent_token(tokens, &mut rand_core::OsRng)?;
    let value = zeroize::Zeroizing::new(token.authorization_header().as_str().to_owned());
    if let Err(error) = endpoint
        .endpoint()
        .store_local_api_credential(Some(value))
        .await
    {
        revoke_agent_token(tokens, token.id());
        return Err(crate::ops::domain(error));
    }
    Ok(token)
}

impl AgentDirectory {
    pub fn new(owner: TokenId) -> Self {
        Self(Arc::new(tokio::sync::Mutex::new(AgentState {
            owner: Some(owner),
            ..Default::default()
        })))
    }
    /// Lend an agent run its own credential for `binding`'s endpoint (PRD §4.9: each agent gets
    /// its own token). It administers nothing, and [`Self::withdraw_run`] ends it.
    pub(crate) async fn lend_run(
        &self,
        tokens: &TokenRegistry,
        binding: RunBinding,
    ) -> Result<rtk_ipc::ClientToken> {
        let token = mint_agent_token(tokens, &mut rand_core::OsRng)?;
        self.0.lock().await.runs.insert(token.id(), binding);
        Ok(token)
    }
    pub(crate) async fn withdraw_run(&self, tokens: &TokenRegistry, token: TokenId) {
        // A request already dispatched must never see a live token without its run binding.
        revoke_agent_token(tokens, token);
        self.0.lock().await.runs.remove(&token);
    }
    pub(crate) async fn run(&self, token: TokenId) -> Option<RunBinding> {
        self.0.lock().await.runs.get(&token).cloned()
    }
    /// Serve an endpoint that is open already as one of the local agents, without a credential.
    #[doc(hidden)]
    pub async fn adopt(&self, endpoint: Arc<crate::endpoint::EndpointRuntime>, state_dir: PathBuf) {
        let mut state = self.0.lock().await;
        let principal = endpoint.principal();
        state.agents.insert(principal, (None, endpoint, state_dir));
    }
    /// The endpoint and state directory of every local agent.
    pub(crate) async fn bindings(&self) -> Vec<(Arc<crate::endpoint::EndpointRuntime>, PathBuf)> {
        self.0
            .lock()
            .await
            .agents
            .values()
            .map(|(_, endpoint, state_dir)| (endpoint.clone(), state_dir.clone()))
            .collect()
    }
    /// Rotation destroys the old key even for agents that failed to open.
    pub(crate) async fn rotation_directories(
        &self,
    ) -> Result<Vec<(rtk_types::PrincipalId, PathBuf)>> {
        let state = self.0.lock().await;
        if let Some((_, directory, outcome)) = state.closed.first() {
            return Err(Error::Explained {
                outcome: outcome.clone(),
                reason: format!(
                    "Cannot rotate custody while agent {} is closed",
                    directory.file_name().unwrap_or_default().to_string_lossy()
                ),
            });
        }
        Ok(state
            .agents
            .iter()
            .map(|(&principal, (_, _, path))| (principal, path.clone()))
            .collect())
    }
    /// Re-open existing identities and their sealed credentials before accepting API calls.
    /// Directory names are validated IDs; no caller supplies a filesystem path.
    pub async fn open(
        owner: TokenId,
        tokens: &TokenRegistry,
        state_dir: &FsPath,
        installation: Arc<crate::endpoint::EndpointRuntime>,
    ) -> Result<Self> {
        let directory = Self::new(owner);
        let root = state_dir.join("agents");
        rtk_ipc::ensure_secure_socket_dir(&root)?;
        let mut state = directory.0.lock().await;
        state.installation = Some(installation.clone());
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            let id = name.to_str().and_then(|name| {
                let encoded = if cfg!(windows) {
                    name.replacen('-', ":", 1)
                } else {
                    name.to_owned()
                };
                encoded
                    .parse::<rtk_types::PrincipalId>()
                    .ok()
                    .filter(|id| agent_directory_name(*id) == name)
            });
            let Some(_id) = id else {
                continue;
            };
            rtk_env::failpoint!("agents.open")
                .map_err(|_| Error::refused(Outcome::Failed, "agent identity directory"))?;
            state.reopen(tokens, &entry.path(), &installation).await;
        }
        crate::secret_state::clear_staging(state_dir);
        for (_, _, path) in state.agents.values() {
            crate::secret_state::clear_staging(path);
        }
        drop(state);
        Ok(directory)
    }
    /// The endpoint whose installation `runtime` is another agent of, or `None` for that
    /// endpoint itself.
    pub(crate) async fn installation_of(
        &self,
        runtime: &crate::endpoint::EndpointRuntime,
    ) -> Option<Arc<crate::endpoint::EndpointRuntime>> {
        let owner = self.0.lock().await.installation.clone()?;
        (owner.device() != runtime.device()).then_some(owner)
    }
    /// The endpoint of this installation that is `principal`'s, if it has one.
    pub(crate) async fn local(
        &self,
        principal: rtk_types::PrincipalId,
    ) -> Option<Arc<crate::endpoint::EndpointRuntime>> {
        let state = self.0.lock().await;
        state
            .agents
            .get(&principal)
            .map(|(_, runtime, _)| runtime.clone())
            .or_else(|| {
                state
                    .installation
                    .clone()
                    .filter(|own| own.principal() == principal)
            })
    }
    /// Attach every agent to the broker the installation is attached to now. One that cannot
    /// attach stays offline and never holds up the others.
    pub async fn attach(&self) {
        let Some(owner) = self.0.lock().await.installation.clone() else {
            return;
        };
        if owner.sequencer().await.is_err() {
            return;
        }
        for agent in self.endpoints().await {
            if let Err(error) = agent.attach_with(&owner).await {
                rtk_env::log::failure(rtk_env::log::Step::Attach, &error.outcome());
            }
        }
    }
    /// Give every agent without a broker session one as soon as the installation has its own, until
    /// `stop`. An installation that starts while its broker cannot be reached gets its session
    /// later, and nobody runs `rtk up` for its agents then.
    pub async fn keep_attached(self, stop: CancellationToken) {
        const SOON: std::time::Duration = std::time::Duration::from_secs(5);
        let mut wait = SOON;
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
            // One that is refused, as a revoked one is, is not asked about every few seconds.
            wait = match self.attach_waiting(&stop).await {
                true => SOON,
                false => (wait * 2).min(std::time::Duration::from_secs(60)),
            };
        }
    }
    /// One round of [`Self::keep_attached`]: `false` when an agent could not be attached.
    async fn attach_waiting(&self, stop: &CancellationToken) -> bool {
        let Some(owner) = self.0.lock().await.installation.clone() else {
            return true;
        };
        if owner.sequencer().await.is_err() {
            return true;
        }
        let mut attached = true;
        for agent in self.endpoints().await {
            if stop.is_cancelled() {
                break;
            }
            if agent.sequencer().await.is_err()
                && let Err(error) = agent.attach_with(&owner).await
            {
                rtk_env::log::failure(rtk_env::log::Step::Attach, &error.outcome());
                attached = false;
            }
        }
        attached
    }
    pub async fn shutdown(&self) {
        for agent in self.endpoints().await {
            agent.shutdown().await;
        }
    }
    pub(crate) async fn endpoints(&self) -> Vec<Arc<crate::endpoint::EndpointRuntime>> {
        self.0
            .lock()
            .await
            .agents
            .values()
            .map(|(_, runtime, _)| runtime.clone())
            .collect()
    }
    /// PRD C1: all persisted endpoint identities, including revoked clients, keep the same
    /// active deployment settings and participate in detail-key retirement.
    pub async fn configure_operational_defaults(
        &self,
        settings: &rtk_types::OperationalDefaults,
    ) -> Result<()> {
        for endpoint in self.endpoints().await {
            let configured = endpoint
                .endpoint()
                .configure_operational_defaults(settings.clone())
                .await;
            // An agent whose state cannot be written keeps what it has; the others go on.
            if let Err(error) = configured {
                rtk_env::log::failure(rtk_env::log::Step::Agent, &error.outcome());
            }
        }
        Ok(())
    }
    /// Hold every endpoint identity to the deployment's security bounds (PRD §3.9). One that cannot
    /// take them would go on under looser ones, so the start fails.
    pub async fn configure_security_bounds(&self, bounds: rtk_types::SecurityBounds) -> Result<()> {
        for endpoint in self.endpoints().await {
            endpoint
                .endpoint()
                .configure_security_bounds(bounds)
                .await
                .map_err(crate::ops::domain)?;
            // The founder's own credential states the objection window; without the root it does so
            // when it is renewed next.
            if let Err(error) = crate::renewal::renew_own(&endpoint).await {
                rtk_env::log::failure(rtk_env::log::Step::Enrollment, &error.outcome());
            }
        }
        Ok(())
    }
    /// Tell every endpoint identity whose withdrawals of a broken mechanism count (PRD §23.4).
    pub async fn configure_release_signers(
        &self,
        signers: &[rtk_crypto::VerifyingKey],
    ) -> Result<()> {
        for endpoint in self.endpoints().await {
            endpoint
                .endpoint()
                .configure_release_signers(signers.to_vec())
                .await
                .map_err(crate::ops::domain)?;
        }
        Ok(())
    }
    /// Put the operator's consent lists and any due manifest version in force at every agent.
    pub async fn apply_consent(&self, config: &crate::config::ConsentConfig) -> Result<()> {
        let Some(founder) = self.0.lock().await.installation.clone() else {
            return Ok(());
        };
        for endpoint in self.endpoints().await {
            if let Err(error) = crate::consent::apply(&endpoint, &founder, config).await {
                rtk_env::log::failure(rtk_env::log::Step::Consent, &error.outcome());
            }
        }
        Ok(())
    }
    /// See [`EndpointRuntime::renew_derivative_consent`].
    pub async fn renew_derivative_consent(&self) {
        for endpoint in self.endpoints().await {
            endpoint.renew_derivative_consent().await;
        }
    }
    pub async fn maintain_disclosure_details(&self) -> Result<()> {
        let endpoints = self.endpoints().await;
        let mut failure = None;
        for endpoint in endpoints {
            if let Err(error) = endpoint.endpoint().maintain_disclosure_details().await {
                rtk_env::log::failure(rtk_env::log::Step::Disclosure, &error.outcome());
                failure = Some(crate::ops::domain(error));
            }
        }
        failure.map_or(Ok(()), Err)
    }
    pub async fn disclosure_retirement_overdue(&self) -> bool {
        self.0
            .lock()
            .await
            .agents
            .values()
            .any(|(_, endpoint, _)| endpoint.endpoint().disclosure_retirement_overdue())
    }
    /// PRD §3.8: every managed endpoint monitors its own authenticated broker connection.
    pub async fn refresh_operator_labels(&self) {
        let endpoints = self.endpoints().await;
        for endpoint in endpoints {
            if let Err(error) = endpoint.refresh_broker_operator_labels().await {
                rtk_env::log::failure(rtk_env::log::Step::Operator, &error.outcome());
            }
        }
    }
    pub async fn is_managed(&self) -> bool {
        self.0.lock().await.owner.is_some()
    }
    pub async fn is_owner(&self, token: TokenId) -> bool {
        self.0.lock().await.owner == Some(token)
    }
    pub async fn endpoint(
        &self,
        token: TokenId,
    ) -> Option<(Arc<crate::endpoint::EndpointRuntime>, PathBuf)> {
        self.0
            .lock()
            .await
            .agents
            .values()
            .find(|entry| entry.0 == Some(token))
            .map(|entry| (entry.1.clone(), entry.2.clone()))
    }
    /// The agent of this installation that its user calls `name`, if there is one.
    pub(crate) async fn principal_named(
        &self,
        name: &str,
    ) -> Result<Option<rtk_types::PrincipalId>> {
        let held = self.0.lock().await.named(name)?;
        Ok(held.map(|runtime| runtime.principal()))
    }
    /// The endpoint this daemon runs for the agent `principal`, and its state directory.
    pub(crate) async fn runtime_of(
        &self,
        principal: rtk_types::PrincipalId,
    ) -> Option<(Arc<crate::endpoint::EndpointRuntime>, PathBuf)> {
        let state = self.0.lock().await;
        let (_, endpoint, directory) = state.agents.get(&principal)?;
        Some((endpoint.clone(), directory.clone()))
    }
    /// The credential of the agent its user calls `name`, which `create` adds to the
    /// installation when there is none.
    async fn named(
        &self,
        context: &crate::ops::DispatchContext,
        caller: ApiCaller,
        name: String,
        create: bool,
        ticket: Option<zeroize::Zeroizing<String>>,
    ) -> Result<AgentCredential> {
        if !valid_agent_name(&name) {
            return Err(Error::malformed("agent name"));
        }
        // Held until the agent is there, so that two calls for one name end in one agent.
        let mut state = self.0.lock().await;
        if state.owner != Some(caller.token) || !context.tokens.is_active(caller.token) {
            return Err(Error::denied("agent token administration"));
        }
        let held = state.named(&name)?;
        let agent = match held {
            Some(runtime) => {
                let credential = runtime
                    .endpoint()
                    .local_api_credential()
                    .await
                    .map_err(crate::ops::domain)?
                    .ok_or_else(|| Error::denied("revoked agent"))?;
                return Ok(AgentCredential {
                    principal: runtime.principal(),
                    device: runtime.device(),
                    authorization: rtk_ipc::BearerToken::from_authorization(credential)?,
                });
            }
            None if create => {
                let ticket = ticket
                    .map(|text| rtk_sdk::TicketHandoff::parse(&text))
                    .transpose()
                    .map_err(|_| Error::malformed("agent invitation"))?;
                Self::add(&mut state, context, Some(&name), ticket).await?
            }
            None => {
                // One whose name cannot be read could be the one that is meant.
                state.may_add()?;
                return Err(Error::refused(Outcome::NotFound, "agent name"));
            }
        };
        Ok(AgentCredential {
            principal: agent.principal,
            device: agent.device,
            authorization: agent.token.authorization_header(),
        })
    }
    async fn mint(
        &self,
        context: &crate::ops::DispatchContext,
        caller: ApiCaller,
        name: Option<&str>,
    ) -> Result<MintedAgent> {
        let mut state = self.0.lock().await;
        if state.owner != Some(caller.token) || !context.tokens.is_active(caller.token) {
            return Err(Error::denied("agent token administration"));
        }
        Self::add(&mut state, context, name, None).await
    }
    async fn add(
        state: &mut AgentState,
        context: &crate::ops::DispatchContext,
        name: Option<&str>,
        ticket: Option<rtk_sdk::TicketHandoff>,
    ) -> Result<MintedAgent> {
        if state.agents.len() >= MAX_AGENTS {
            return Err(Error::refused(Outcome::Overloaded, "local agents"));
        }
        let owner = state
            .installation
            .clone()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "agent installation"))?;
        let root = context.state_dir.join("agents");
        let earlier = name.and_then(|name| state.unfinished.get(name).cloned());
        if earlier.is_none() {
            state.may_add()?;
        }
        // An invitation is the word of the org's own authority, wherever that is. Without one, the
        // installation that doesn't hold the authority asks it, before anything is made.
        let (ticket, asked) = match ticket {
            Some(ticket) => (Some(ticket), None),
            None if crate::identity::org_authority(&owner).await.is_ok() => (None, None),
            None => {
                let ticket = parents_ticket(&owner, earlier.as_deref()).await?;
                let text = ticket.to_text().map_err(crate::ops::domain)?;
                (Some(ticket), Some(text))
            }
        };
        let begun = earlier.is_some();
        let directory = match earlier {
            Some(directory) => directory,
            None => {
                // The directory name is independent of registry IDs, which restart from one.
                let mut random = [0; 16];
                rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
                let directory = root.join(agent_directory_name(
                    rtk_types::PrincipalId::from_bytes(random),
                ));
                rtk_ipc::ensure_secure_socket_dir(&directory)?;
                directory
            }
        };
        // On disk before anything that makes it an agent, so that whatever stops the rest, the
        // name leads back here.
        let marker = directory.join(UNFINISHED);
        write_once(&marker, b"")?;
        if let Some(asked) = &asked {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&marker)?;
            file.write_all(asked.as_bytes())?;
            file.sync_all()?;
        }
        write_once(
            &directory.join(AGENT_NAME),
            name.unwrap_or_default().as_bytes(),
        )?;
        rtk_crypto::private_fs::sync_directory(&directory)?;
        rtk_crypto::private_fs::sync_directory(&root)?;
        if let Some(name) = name {
            state.unfinished.insert(name.to_owned(), directory.clone());
        }
        let made = Self::make(&directory, &owner, context, ticket).await;
        // A ticket that lapsed unused makes way for a new one the next time.
        if asked.is_some()
            && let Err(error) = &made
            && error.outcome() == Outcome::NotAdmitted
        {
            std::fs::write(&marker, b"")?;
        }
        let (endpoint, token) = made.map_err(|error| match (name, error.outcome()) {
            // A power cut left a file of it half written. It has no identity to lose.
            (Some(name), Outcome::Malformed) if begun => Error::Agents(format!(
                "making the agent {name} stopped earlier and cannot go on: a file in {} is damaged. That agent never had an identity, so move the directory out of `agents` and repeat the command",
                directory.display()
            )),
            _ => error,
        })?;
        let principal = endpoint.principal();
        let device = endpoint.device();
        // Known here before anything else is awaited: a caller that hangs up from now on finds
        // this agent under its name.
        finished(&directory);
        let name = name.unwrap_or_default();
        state.unfinished.remove(name);
        state.names.insert(principal, name.to_owned());
        state
            .agents
            .insert(principal, (Some(token.id()), endpoint.clone(), directory));
        named(&owner, principal, name).await;
        // Without a broker session the agent works offline until the installation has one.
        if owner.sequencer().await.is_ok()
            && let Err(error) = endpoint.attach_with(&owner).await
        {
            rtk_env::log::failure(rtk_env::log::Step::Attach, &error.outcome());
        }
        Ok(MintedAgent {
            token,
            principal,
            device,
        })
    }
    /// Make an agent of `owner`'s installation in `directory`, with its credential.
    async fn make(
        directory: &FsPath,
        owner: &Arc<crate::endpoint::EndpointRuntime>,
        context: &crate::ops::DispatchContext,
        ticket: Option<rtk_sdk::TicketHandoff>,
    ) -> Result<(Arc<crate::endpoint::EndpointRuntime>, rtk_ipc::ClientToken)> {
        let endpoint =
            Arc::new(crate::endpoint::EndpointRuntime::open_agent(directory, owner, ticket).await?);
        endpoint
            .endpoint()
            .configure_operational_defaults(context.config.active_operational().clone())
            .await
            .map_err(crate::ops::domain)?;
        endpoint
            .endpoint()
            .configure_security_bounds(context.config.active_bounds())
            .await
            .map_err(crate::ops::domain)?;
        endpoint
            .endpoint()
            .configure_release_signers(context.config.active_release_signers().keys.clone())
            .await
            .map_err(crate::ops::domain)?;
        crate::consent::apply(&endpoint, owner, context.config.active_consent()).await?;
        let token = issue_credential(&context.tokens, &endpoint).await?;
        Ok((endpoint, token))
    }
    async fn revoke(
        &self,
        context: &crate::ops::DispatchContext,
        caller: ApiCaller,
        principal: rtk_types::PrincipalId,
    ) -> Result<()> {
        let mut state = self.0.lock().await;
        if state.owner != Some(caller.token) || !context.tokens.is_active(caller.token) {
            return Err(Error::denied("agent token administration"));
        }
        if let Some((token, endpoint, directory)) = state.agents.get_mut(&principal) {
            // With the marker of an unfinished agent, the next start would issue it a new one.
            unmark(directory)?;
            endpoint
                .endpoint()
                .store_local_api_credential(None)
                .await
                .map_err(crate::ops::domain)?;
            if let Some(token) = token.take() {
                revoke_agent_token(&context.tokens, token);
            }
        }
        Ok(())
    }

    async fn issue(
        &self,
        context: &crate::ops::DispatchContext,
        caller: ApiCaller,
        principal: rtk_types::PrincipalId,
    ) -> Result<MintedAgent> {
        let mut state = self.0.lock().await;
        if state.owner != Some(caller.token) || !context.tokens.is_active(caller.token) {
            return Err(Error::denied("agent token administration"));
        }
        let (previous, endpoint, _) = state
            .agents
            .get_mut(&principal)
            .ok_or_else(|| Error::refused(Outcome::NotFound, "agent principal"))?;
        let token = issue_credential(&context.tokens, endpoint).await?;
        if let Some(previous) = previous.replace(token.id()) {
            revoke_agent_token(&context.tokens, previous);
        }
        Ok(MintedAgent {
            token,
            principal,
            device: endpoint.device(),
        })
    }
}

/// Credential transfer at the private local API boundary. Never debug or serialize this type.
pub struct MintedAgent {
    pub token: rtk_ipc::ClientToken,
    pub principal: rtk_types::PrincipalId,
    pub device: rtk_types::DeviceId,
}

/// An issued per-agent credential, received only over authenticated private IPC.
pub struct AgentCredential {
    pub principal: rtk_types::PrincipalId,
    pub device: rtk_types::DeviceId,
    pub authorization: rtk_ipc::BearerToken,
}

/// Mint through the same local API served by the shipped daemon.
pub async fn mint_local_agent(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
) -> Result<AgentCredential> {
    let value = local_agent_control(socket, uid, token, "/v1/agents", b"{}".to_vec()).await?;
    agent_credential(value)
}

/// The credential of the agent called `name` in the installation the daemon at `socket` serves,
/// added to it first when `create` says so and it has none.
pub async fn named_local_agent(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    name: &str,
    create: bool,
    ticket: Option<&str>,
) -> Result<AgentCredential> {
    if !valid_agent_name(name) {
        return Err(Error::malformed("agent name"));
    }
    let deadline = if create {
        crate::supervisor::START_PATIENCE
    } else {
        REQUEST_DEADLINE
    };
    let (status, _, body) = local_post_within(
        deadline,
        socket,
        uid,
        token,
        &format!("/v1/agents/named/{name}"),
        "application/json",
        zeroize::Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({ "create": create, "ticket": ticket }))
                .map_err(|_| Error::malformed("agent request"))?,
        ),
        16 * 1024,
    )
    .await?;
    match status {
        StatusCode::OK => agent_credential(
            serde_json::from_slice(&body).map_err(|_| Error::malformed("agent token response"))?,
        ),
        StatusCode::NOT_FOUND => Err(Error::refused(Outcome::NotFound, "agent name")),
        StatusCode::TOO_MANY_REQUESTS => Err(Error::refused(Outcome::Overloaded, "local agents")),
        StatusCode::CONFLICT => Err(Error::refused(Outcome::NotAdmitted, "agent enrollment")),
        StatusCode::LOCKED => {
            #[derive(serde::Deserialize)]
            struct Off {
                reason: String,
                outcome: Option<Outcome>,
            }
            let Off { reason, outcome } = serde_json::from_slice(&body)
                .map_err(|_| Error::malformed("agent token response"))?;
            Err(match outcome {
                Some(outcome @ (Outcome::PolicyDenied | Outcome::Overloaded)) => {
                    Error::Explained { outcome, reason }
                }
                None => Error::Agents(reason),
                _ => Error::malformed("agent ticket refusal"),
            })
        }
        StatusCode::FORBIDDEN => Err(Error::denied("agent token administration")),
        _ => Err(Error::refused(Outcome::Failed, "agent enrollment")),
    }
}

/// Rotate a credential for an existing agent without replacing its identity or MLS state.
pub async fn issue_local_agent(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    principal: rtk_types::PrincipalId,
) -> Result<AgentCredential> {
    let value = local_agent_control(
        socket,
        uid,
        token,
        &format!("/v1/agents/{principal}/token"),
        b"{}".to_vec(),
    )
    .await?;
    agent_credential(value)
}

fn agent_credential(mut value: Value) -> Result<AgentCredential> {
    let principal = serde_json::from_value(
        value
            .get("principal")
            .cloned()
            .ok_or_else(|| Error::malformed("agent credential"))?,
    )
    .map_err(|_| Error::malformed("agent principal"))?;
    let device = serde_json::from_value(
        value
            .get("device")
            .cloned()
            .ok_or_else(|| Error::malformed("agent credential"))?,
    )
    .map_err(|_| Error::malformed("agent device"))?;
    let authorization = value
        .get_mut("authorization")
        .map(Value::take)
        .and_then(|v| match v {
            Value::String(text) => Some(zeroize::Zeroizing::new(text)),
            _ => None,
        })
        .ok_or_else(|| Error::malformed("agent token"))?;
    Ok(AgentCredential {
        principal,
        device,
        authorization: rtk_ipc::BearerToken::from_authorization(authorization)?,
    })
}
pub async fn revoke_local_agent(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    principal: rtk_types::PrincipalId,
) -> Result<()> {
    local_agent_control(
        socket,
        uid,
        token,
        &format!("/v1/agents/{principal}/revoke"),
        b"{}".to_vec(),
    )
    .await?;
    Ok(())
}
async fn local_agent_control(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    path: &str,
    payload: Vec<u8>,
) -> Result<Value> {
    let (status, _, body) = local_post(
        socket,
        uid,
        token,
        path,
        "application/json",
        zeroize::Zeroizing::new(payload),
        1024,
    )
    .await?;
    if !status.is_success() {
        return Err(Error::denied("agent token administration"));
    }
    serde_json::from_slice(&body).map_err(|_| Error::malformed("agent token response"))
}

/// One POST over the UID-checked local socket. The request body is the caller's zeroizing buffer
/// itself and the reply is read into one; the flag says whether the daemon answered with a binary
/// frame rather than a JSON document.
///
/// What this wipes is what it holds the only handle to: its own buffers, and a reply frame hyper
/// hands over exclusively (see `read_private`). hyper's connection buffers that it keeps, the
/// request as hyper writes it (it may flatten a small one into its write buffer) and the
/// kernel's socket buffers are out of reach, so a private frame is not wiped end to end.
pub(crate) async fn local_post(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    path: &str,
    content_type: &'static str,
    payload: zeroize::Zeroizing<Vec<u8>>,
    limit: usize,
) -> Result<(StatusCode, bool, zeroize::Zeroizing<Vec<u8>>)> {
    let deadline = REQUEST_DEADLINE;
    local_post_within(
        deadline,
        socket,
        uid,
        token,
        path,
        content_type,
        payload,
        limit,
    )
    .await
}
#[allow(clippy::too_many_arguments)]
async fn local_post_within(
    deadline: Duration,
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    path: &str,
    content_type: &'static str,
    payload: zeroize::Zeroizing<Vec<u8>>,
    limit: usize,
) -> Result<(StatusCode, bool, zeroize::Zeroizing<Vec<u8>>)> {
    rtk_env::log::observe(rtk_env::log::Step::Ipc, Some(deadline), async {
        tokio::time::timeout(deadline, async {
        let socket = rtk_ipc::connect_stream(socket).await?;
        if rtk_ipc::peer_credentials(&socket)?.uid != uid {
            return Err(Error::denied("local API server uid"));
        }
        let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
            .await
            .map_err(|_| Error::refused(Outcome::TargetUnavailable, "local API connection"))?;
        let mut request = http::Request::builder()
            .method("POST")
            .uri(path)
            .header(header::HOST, "localhost")
            .header(header::AUTHORIZATION, token.as_str())
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(Bytes::from_owner(payload)))
            .map_err(|_| Error::malformed("local API request"))?;
        rtk_api::local_header(request.headers_mut());
        let exchange = async {
            let response = sender.send_request(request).await.map_err(|_| {
                Error::refused(Outcome::OutcomeUnknown { reason: None }, "local API reply")
            })?;
            let status = response.status();
            // LOCKED carries the reason a local agent cannot start or be added.
            if !status.is_success() && status != StatusCode::LOCKED {
                return Ok((status, false, zeroize::Zeroizing::new(Vec::new())));
            }
            let binary = response
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|value| value == "application/octet-stream");
            let expected = response
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()?.parse().ok());
            let body = read_private(Body::new(response.into_body()), limit, expected)
                .await
                .ok_or_else(|| Error::malformed("local API reply bounds"))?;
            Ok((status, binary, body))
        };
        tokio::pin!(exchange, driver);
        tokio::select! { biased; value = &mut exchange => value, _ = &mut driver => exchange.await }
    })
    .await
    .map_err(|_| Error::refused(Outcome::TimedOut, "local API deadline"))?
    })
    .await
}

/// Read a bounded body straight into one zeroizing allocation of the announced length (or of the
/// limit when none is announced), so no earlier, smaller copy of a private frame is left behind
/// by growth. `None` when it exceeds `limit` or the transport fails.
///
/// Each frame hyper delivers is a `Bytes`. After it is copied out, the frame is wiped when this
/// code holds the only handle to it, which is the usual case for a small request that arrived
/// with its headers (an enrollment bearer's frame). A frame that shares hyper's connection read
/// buffer cannot be made mutable and is only dropped: it stays in that buffer until hyper reuses
/// or frees it. Frames of a large body, which arrive in several reads, are of this kind.
pub(crate) async fn read_private(
    mut body: Body,
    limit: usize,
    announced: Option<usize>,
) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use http_body_util::BodyExt;
    if announced.is_some_and(|length| length > limit) {
        return None;
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(announced.unwrap_or(limit)));
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.ok()?.into_data() {
            if bytes.len() + data.len() > limit {
                wipe(data);
                return None;
            }
            bytes.extend_from_slice(&data);
            wipe(data);
        }
    }
    Some(bytes)
}

/// Zero a frame in place if nothing else can see its memory; otherwise leave it alone.
fn wipe(frame: Bytes) {
    use zeroize::Zeroize;
    if let Ok(mut exclusive) = frame.try_into_mut() {
        exclusive.as_mut().zeroize();
    }
}

impl crate::ops::DispatchContext {
    pub async fn apply_authority_feeds(
        &self,
        caller: ApiCaller,
        feeds: rtk_proto::Signed<rtk_sdk::AuthorityFeeds>,
    ) -> Result<()> {
        if !self.tokens.is_active(caller.token) {
            return Err(Error::denied("local API token revoked"));
        }
        let endpoint = match self.agents.endpoint(caller.token).await {
            Some((endpoint, _)) => endpoint,
            None if !self.agents.is_managed().await || self.agents.is_owner(caller.token).await => {
                self.endpoint()?
            }
            None => return Err(Error::denied("local API token has no agent binding")),
        };
        endpoint
            .endpoint()
            .apply_feeds(feeds)
            .await
            .map_err(crate::ops::domain)
    }
    pub async fn mint_agent(&self, caller: ApiCaller) -> Result<MintedAgent> {
        self.agents.mint(self, caller, None).await
    }
    async fn shell_principal(
        &self,
        caller: ApiCaller,
    ) -> Result<Arc<crate::endpoint::EndpointRuntime>> {
        match self.agents.endpoint(caller.token).await {
            Some((endpoint, _)) => Ok(endpoint),
            None if self.agents.is_owner(caller.token).await => self.endpoint(),
            None => Err(Error::denied("local API token has no agent binding")),
        }
    }
    /// Take a step of the installation's owner about the consent of its own principal or of one of
    /// its agents (`rtk consent review`, `reset`, `block`, `widen`, `allow-pull`). An agent's own token is refused: an
    /// agent does not extend by itself what its person once allowed.
    pub async fn consent_step(
        &self,
        caller: ApiCaller,
        request: crate::consent::Request,
    ) -> Result<Value> {
        use crate::consent::Step;
        if !self.agents.is_owner(caller.token).await {
            return Err(Error::denied(
                "the owner of this installation decides what its agents accept, not an agent",
            ));
        }
        let runtime = match &request.agent {
            None => self.endpoint()?,
            Some(name) => self
                .agents
                .0
                .lock()
                .await
                .named(name)?
                .ok_or_else(|| Error::refused(Outcome::NotFound, "agent name"))?,
        };
        match request.step {
            Step::Reset { code } => {
                let operation = rtk_api::OperationId::ConsentReplace;
                match crate::consent::reset(&runtime, code.as_deref()).await? {
                    crate::consent::Loosening::Shown(id, text) => {
                        reported(operation, Outcome::CeremonyRequired, Some(id), Some(&text))
                    }
                    crate::consent::Loosening::Signed(signed) => {
                        let input = rtk_api::dto::ControllerStatementRequest {
                            statement: rtk_api::dto::Rce::new(&*signed)
                                .map_err(crate::ops::domain)?,
                        };
                        let mut context = self.clone();
                        context.endpoint = Some(runtime);
                        crate::ops::dispatch_with_caller(
                            Some(caller),
                            operation,
                            rtk_api::Request::ConsentReplace(input),
                            Arc::new(context),
                        )
                        .await
                    }
                }
            }
            Step::Review { code } => {
                let operation = rtk_api::OperationId::ConsentReplace;
                match crate::consent::review(&runtime, code.as_deref()).await? {
                    Some((version, text)) => {
                        let outcome = Outcome::CeremonyRequired;
                        reported(operation, outcome, Some(version), Some(&text))
                    }
                    None => reported(
                        operation,
                        Outcome::DurablyQueued,
                        None,
                        Some(
                            "approved. Allowances may renew for 30 days at a time for 90 days and last up to 120 days. Bridge opt-ins do not renew. Check `rtk airlock list` for introductions still waiting",
                        ),
                    ),
                }
            }
            Step::LiftThread {
                space,
                thread,
                code,
            } => {
                let (shown, effect) =
                    crate::consent::lift_thread(&runtime, space, thread, code.as_deref()).await?;
                shell_consent(shown, effect)
            }
            Step::Widen { space, value, code } => {
                let (shown, effect) =
                    crate::consent::widen(&runtime, space, value, code.as_deref()).await?;
                shell_consent(shown, effect)
            }
            Step::AllowPull {
                space,
                sender,
                code,
            } => shell_consent(
                crate::consent::allow_pull(&runtime, space, sender, code.as_deref()).await?,
                crate::consent::PULLED,
            ),
            Step::Block { principal } => {
                let holds = crate::consent::block(&runtime, principal).await?;
                let operation = rtk_api::OperationId::ConsentNarrow;
                let whom = request
                    .agent
                    .map_or_else(|| "you".to_owned(), |name| format!("the agent {name}"));
                let reason = format!(
                    "{principal} is blocked from now on, for {whom} ({}), {holds}. Every other agent of this installation needs its own block. Messages in a space you share still arrive.",
                    runtime.principal()
                );
                reported(operation, Outcome::DurablyQueued, None, Some(&reason))
            }
        }
    }
    /// Show the caller's person a pending decision, or carry out the one they made in a shell of
    /// this machine (§20.1). It is no operation of the catalogue, so no MCP client or other
    /// program an agent drives is ever offered it.
    pub async fn decide_in_shell(
        self: Arc<Self>,
        caller: ApiCaller,
        proposal: rtk_types::ProposalId,
        decision: crate::ceremony::ShellDecision,
    ) -> Result<Value> {
        let runtime = self.shell_principal(caller).await?;
        let operation = rtk_api::OperationId::Confirm;
        let given = decision.given.is_some();
        let asked = match (&decision.key, &decision.given) {
            (None, _) => None,
            (Some(_), Some(given)) => Some(
                given
                    .decode()
                    .ok()
                    .filter(|given: &rtk_proto::Proposal| given.id == proposal)
                    .ok_or_else(|| Error::malformed("proposal"))?,
            ),
            // A secret's waits beside the secret and a bridge's in its space: `proposal.get` finds it.
            (Some(_), None) => Some(self.clone().held_proposal(caller, proposal).await?),
        };
        if asked
            .as_ref()
            .is_some_and(|asked| asked.principal != runtime.principal())
        {
            return Err(Error::denied("this decision is another principal's"));
        }
        if let (Some(crate::ceremony::KeyAnswer::Touched(touched)), Some(asked)) =
            (&decision.key, &asked)
        {
            let (confirmation, recovery) = CALLER
                .scope(
                    caller,
                    crate::ceremony::confirm_by_key(&runtime, asked, touched, decision.decline),
                )
                .await?;
            // Whoever asked to save the recovery code takes the confirmation along: the code goes,
            // sealed, to the client that shows both.
            if recovery || given {
                let confirmation = rtk_api::dto::Rce::new(&confirmation)
                    .map_err(|_| Error::malformed("ceremony confirmation"))?;
                if !touched.secret_grants.is_empty() {
                    return Ok(
                        serde_json::json!({ "proposal": proposal, "confirmation": confirmation, "secret_grants": touched.secret_grants }),
                    );
                }
                return Ok(serde_json::json!({ "confirmation": confirmation }));
            }
            return self
                .confirm_as(
                    caller,
                    proposal,
                    &confirmation,
                    touched.secret_grants.clone(),
                )
                .await;
        }
        if let Some(asked) = &asked {
            let who = match rtk_sdk::proposal_decision(asked) {
                Ok(decision) => who_they_are(&runtime, &decision).await?,
                Err(_) => {
                    // Refused before anybody is asked to touch a key.
                    crate::security_key::rendered(asked, &[])?;
                    String::new()
                }
            };
            let shown = crate::ceremony::show_for_key(&runtime, asked, who).await?;
            return serde_json::to_value(shown).map_err(|_| Error::malformed("decision"));
        }
        let Some(code) = decision.code else {
            let (rendered, code) = crate::ceremony::shown(&runtime, proposal).await?;
            let decision =
                rtk_sdk::proposal_decision(&rendered.proposal).map_err(crate::ops::domain)?;
            let mut who = who_they_are(&runtime, &decision).await?;
            if !who.is_empty() {
                who.push_str("\nDecision covered by the code:\n");
            }
            let answer = crate::ceremony::how_to_answer(&runtime, &decision, &code).await?;
            let text = format!("{who}{}\n{answer}", rendered.text);
            return reported(
                operation,
                Outcome::CeremonyRequired,
                Some(proposal),
                Some(&text),
            );
        };
        let confirmation =
            crate::ceremony::confirm_in_shell(&runtime, proposal, &code, decision.decline).await?;
        self.confirm_as(caller, proposal, &confirmation, Vec::new())
            .await
    }
    /// The pending proposal of the caller, wherever it waits.
    async fn held_proposal(
        self: Arc<Self>,
        caller: ApiCaller,
        proposal: rtk_types::ProposalId,
    ) -> Result<rtk_proto::Proposal> {
        let operation = rtk_api::OperationId::ProposalGet;
        let request = rtk_api::Request::ProposalGet(rtk_api::dto::ProposalRequest { proposal });
        let value =
            crate::ops::dispatch_with_caller(Some(caller), operation, request, self).await?;
        let view = value
            .pointer("/reply/result")
            .ok_or_else(|| Error::refused(Outcome::NotFound, "no such decision waits here"))?;
        serde_json::from_value::<rtk_api::dto::ProposalView>(view.clone())
            .map_err(|_| Error::malformed("proposal"))?
            .proposal
            .decode()
            .map_err(|_| Error::malformed("proposal"))
    }
    /// Carry out what a person confirmed on this computer.
    async fn confirm_as(
        self: Arc<Self>,
        caller: ApiCaller,
        proposal: rtk_types::ProposalId,
        confirmation: &rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
        secret_grants: Vec<rtk_api::dto::Rce<rtk_secrets::policy::SignedGrant>>,
    ) -> Result<Value> {
        let operation = rtk_api::OperationId::Confirm;
        let request = rtk_api::Request::Confirm(rtk_api::dto::ConfirmRequest {
            proposal,
            confirmation: Some(
                rtk_api::dto::Rce::new(confirmation)
                    .map_err(|_| Error::malformed("ceremony confirmation"))?,
            ),
            secret_grants,
        });
        crate::ops::dispatch_with_caller(Some(caller), operation, request, self).await
    }
    /// Take a step of making security keys the controllers of the installation's own principal.
    pub async fn key_step(
        &self,
        caller: ApiCaller,
        step: crate::security_key::KeyStep,
    ) -> Result<Value> {
        if !self.agents.is_owner(caller.token).await {
            return Err(Error::denied(
                "the owner of this installation enrolls a security key, not an agent",
            ));
        }
        let runtime = self.endpoint()?;
        CALLER
            .scope(caller, crate::security_key::enroll::step(&runtime, step))
            .await
    }
    pub async fn named_agent(
        &self,
        caller: ApiCaller,
        name: String,
        create: bool,
        ticket: Option<zeroize::Zeroizing<String>>,
    ) -> Result<AgentCredential> {
        self.agents.named(self, caller, name, create, ticket).await
    }
    pub async fn issue_agent(
        &self,
        caller: ApiCaller,
        principal: rtk_types::PrincipalId,
    ) -> Result<MintedAgent> {
        self.agents.issue(self, caller, principal).await
    }
    pub async fn revoke_agent(
        &self,
        caller: ApiCaller,
        principal: rtk_types::PrincipalId,
    ) -> Result<()> {
        self.agents.revoke(self, caller, principal).await?;
        // A delegate is worth no more than the agent it acts for (§12.1).
        self.delegates.end_all_of(principal).await;
        Ok(())
    }
}

/// The surface-to-domain seam. Implementations use the SDK and domain crates; the server never
/// substitutes a transport success for an operation outcome. Changes wake SSE readers, which
/// execute their authorized read again. A closed change feed ends the stream explicitly.
pub type SignedAuthorityFeeds = rtk_proto::Signed<rtk_sdk::AuthorityFeeds>;
// `/v1/authority-feeds` is a private ingestion route, not an authority producer. A deployment's
// broker feed collector submits its broker-signed revocation/burn/KT snapshot here after
// replication and on refresh. UID and per-agent token checks select the consuming endpoint;
// `Endpoint::apply_feeds` verifies the pinned broker signature and monotonic heads. Policy
// loosening requires fresh inputs. A protective retention hold can execute without this feed.

pub trait ApiExecutor: Send + Sync + 'static {
    /// Only the serving daemon knows which endpoint owns the local notification index.
    fn bridge_state(&self) -> Option<&FsPath> {
        None
    }

    /// The identity authority service's private frame (`/v1/authority`). The transport has
    /// authenticated the caller before the body is read; the frame may carry a bearer secret.
    fn authority_call(
        &self,
        _caller: ApiCaller,
        _frame: zeroize::Zeroizing<Vec<u8>>,
    ) -> impl Future<Output = Result<zeroize::Zeroizing<Vec<u8>>>> + Send {
        async {
            Err(Error::refused(
                Outcome::TargetUnavailable,
                "authority role is not configured",
            ))
        }
    }
    fn apply_authority_feeds(
        &self,
        _caller: ApiCaller,
        _feeds: rtk_proto::Signed<rtk_sdk::AuthorityFeeds>,
    ) -> impl Future<Output = Result<()>> + Send {
        async { Err(Error::denied("authority feed input")) }
    }
    fn execute(
        &self,
        caller: ApiCaller,
        request: rtk_api::Request,
    ) -> impl Future<Output = Result<Value>> + Send;
    fn changes(&self) -> watch::Receiver<u64>;
    /// The daemon's local delegates (§12.5). Their tokens are not client tokens.
    fn delegates(&self) -> Option<&Delegates> {
        None
    }
    fn mint_agent(&self, _caller: ApiCaller) -> impl Future<Output = Result<MintedAgent>> + Send {
        async { Err(Error::denied("agent token administration")) }
    }
    fn consent_step(
        &self,
        _caller: ApiCaller,
        _request: crate::consent::Request,
    ) -> impl Future<Output = Result<Value>> + Send {
        async { Err(Error::denied("shell decisions")) }
    }
    /// A step of making security keys the controllers (`rtk enroll --security-key`).
    fn key_step(
        &self,
        _caller: ApiCaller,
        _step: crate::security_key::KeyStep,
    ) -> impl Future<Output = Result<Value>> + Send {
        async { Err(Error::denied("security key enrollment")) }
    }
    fn decide_in_shell(
        &self,
        _caller: ApiCaller,
        _proposal: rtk_types::ProposalId,
        _decision: crate::ceremony::ShellDecision,
    ) -> impl Future<Output = Result<Value>> + Send {
        async { Err(Error::denied("shell decisions")) }
    }
    fn named_agent(
        &self,
        _caller: ApiCaller,
        _name: String,
        _create: bool,
        _ticket: Option<zeroize::Zeroizing<String>>,
    ) -> impl Future<Output = Result<AgentCredential>> + Send {
        async { Err(Error::denied("agent token administration")) }
    }
    fn issue_agent(
        &self,
        _caller: ApiCaller,
        _principal: rtk_types::PrincipalId,
    ) -> impl Future<Output = Result<MintedAgent>> + Send {
        async { Err(Error::denied("agent token administration")) }
    }
    fn revoke_agent(
        &self,
        _caller: ApiCaller,
        _principal: rtk_types::PrincipalId,
    ) -> impl Future<Output = Result<()>> + Send {
        async { Err(Error::denied("agent token administration")) }
    }
}

#[cfg(feature = "opaque")]
#[derive(Default)]
struct BridgeGrants {
    tokens: TokenRegistry,
    pending: std::collections::BTreeMap<TokenId, (ApiCaller, [u8; 32], tokio::time::Instant)>,
}

struct Shared<E> {
    mcp_pool: std::sync::OnceLock<Option<rtk_crypto::ComputePool>>,
    #[cfg(feature = "opaque")]
    bridge: tokio::sync::Mutex<BridgeGrants>,
    executor: Arc<E>,
    tokens: TokenRegistry,
    shutdown: CancellationToken,
    uid: u32,
    /// The account an installed service keeps for the person alone.
    person: Option<u32>,
}
struct Connection<E> {
    mcp: Arc<tokio::sync::Mutex<Option<mcp::Grant>>>,
    shared: Arc<Shared<E>>,
    guard: Option<Arc<LoopbackHttpGuard>>,
    /// Root, asking an installed service of somebody else's account.
    administrator: bool,
    /// The account an installed service keeps for the person alone.
    person: bool,
    /// The confined delegate whose own listener this connection came through.
    door: Option<Arc<Live>>,
    /// Closes the connection when the delegate that uses it ends.
    delegate: Arc<watch::Sender<Option<CancellationToken>>>,
}
impl<E> Connection<E> {
    fn new(shared: Arc<Shared<E>>, guard: Option<Arc<LoopbackHttpGuard>>) -> Self {
        Self {
            mcp: Default::default(),
            shared,
            guard,
            administrator: false,
            person: false,
            door: None,
            delegate: Arc::new(watch::channel(None).0),
        }
    }
}
impl<E> Clone for Connection<E> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            mcp: self.mcp.clone(),
            guard: self.guard.clone(),
            administrator: self.administrator,
            person: self.person,
            door: self.door.clone(),
            delegate: self.delegate.clone(),
        }
    }
}

/// Who is asking: a client of the daemon, or a delegate of one.
#[derive(Clone)]
enum Asking {
    Client((ApiCaller, [u8; 32])),
    Delegate(Arc<Live>),
}
impl Asking {
    fn active<E>(&self, state: &Connection<E>) -> bool {
        match self {
            Self::Client((caller, _)) => state.shared.tokens.is_active(caller.token),
            Self::Delegate(live) => live.active(),
        }
    }
}

/// A bound local service. `run` owns every connection and waits for shutdown completion. The
/// optional TCP listener is created only when the validated configuration explicitly enables it.
pub struct LocalApi<E> {
    local: PeerListener,
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    keeper: Option<PeerListener>,
    #[cfg(unix)]
    socket: PathBuf,
    #[cfg(unix)]
    socket_inode: (u64, u64),
    loopback: Option<(rtk_ipc::Listening, Arc<LoopbackHttpGuard>)>,
    loopback_label: &'static str,
    doors: Option<tokio::sync::mpsc::Receiver<Door>>,
    shared: Arc<Shared<E>>,
}
impl<E: ApiExecutor> LocalApi<E> {
    pub async fn bind(
        socket: impl AsRef<FsPath>,
        expected_uid: u32,
        tokens: TokenRegistry,
        executor: Arc<E>,
        loopback: &LoopbackConfig,
    ) -> Result<Self> {
        let socket = socket.as_ref();
        let local = PeerListener::bind(socket, expected_uid).await?;
        Self::serving(
            local,
            socket,
            expected_uid,
            None,
            tokens,
            executor,
            loopback,
        )
        .await
    }
    /// The API of an installed service (§17.5): for `operator`'s account, for root, whom a caller is
    /// only by an elevation the operator's agents cannot make, and for the account the person keeps
    /// to themselves, if the installation names one.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub async fn bind_installed(
        socket: impl AsRef<FsPath>,
        operator: u32,
        person: Option<u32>,
        tokens: TokenRegistry,
        executor: Arc<E>,
        loopback: &LoopbackConfig,
    ) -> Result<Self> {
        let socket = socket.as_ref();
        let admitted: Vec<_> = [operator, rtk_ipc::ADMINISTRATORS]
            .into_iter()
            .chain(person)
            .collect();
        let local = PeerListener::bind_for(socket, &admitted).await?;
        let api =
            Self::serving(local, socket, operator, person, tokens, executor, loopback).await?;
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        {
            let endpoint = crate::service::Service::Endpoint;
            if socket == endpoint.api_socket() && matches!(endpoint.agent_programs(), Ok(Some(_))) {
                let mut api = api;
                api.keeper = Some(
                    PeerListener::bind(endpoint.keeper_socket(), rtk_ipc::current_user_id())
                        .await?,
                );
                return Ok(api);
            }
        }
        Ok(api)
    }
    async fn serving(
        local: PeerListener,
        socket: &FsPath,
        expected_uid: u32,
        person: Option<u32>,
        tokens: TokenRegistry,
        executor: Arc<E>,
        loopback: &LoopbackConfig,
    ) -> Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        let decision = loopback.decision(tokens.clone())?;
        let loopback_label = decision.label();
        let tcp = match decision {
            LoopbackDecision::Enabled(guard) => {
                Some((rtk_ipc::listen(loopback.address).await?, Arc::new(guard)))
            }
            LoopbackDecision::Disabled => None,
        };
        let socket = socket.to_path_buf();
        #[cfg(unix)]
        let metadata = std::fs::symlink_metadata(&socket)?;
        Ok(Self {
            doors: executor
                .delegates()
                .and_then(|delegates| delegates.serve(&socket)),
            local,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            keeper: None,
            #[cfg(unix)]
            socket,
            #[cfg(unix)]
            socket_inode: (metadata.dev(), metadata.ino()),
            loopback: tcp,
            loopback_label,
            shared: Arc::new(Shared {
                mcp_pool: Default::default(),
                #[cfg(feature = "opaque")]
                bridge: Default::default(),
                executor,
                tokens,
                shutdown: CancellationToken::new(),
                uid: expected_uid,
                person,
            }),
        })
    }
    pub fn loopback_addr(&self) -> Result<Option<SocketAddr>> {
        Ok(self.loopback.as_ref().map(|(listener, _)| listener.address))
    }
    pub fn loopback_label(&self) -> &'static str {
        self.loopback_label
    }
    pub async fn run(mut self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let mut tasks = JoinSet::new();
        // Confined delegates have connections of their own to use up, never the clients'.
        let mut doors = JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            // accept/join_next are cancellation-safe; no partially parsed message is reused.
            tokio::select! {
                biased;
                () = &mut shutdown => break,
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    if result.is_err() {
                        self.shared.shutdown.cancel();
                        tasks.shutdown().await;
                        return Err(Error::refused(Outcome::Failed, "local API connection task"));
                    }
                },
                Some(_) = doors.join_next(), if !doors.is_empty() => {},
                Some(door) = async { match &mut self.doors { Some(doors) => doors.recv().await, None => None } } => {
                    doors.spawn(rtk_env::log::task(rtk_env::log::Step::Worker,serve_door(door, self.shared.clone())));
                },
                accepted = async {
                    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", windows))]
                    if let Some(keeper) = &self.keeper {
                        return tokio::select! {
                            client = self.local.accept() => client,
                            agent = keeper.accept() => agent,
                        };
                    }
                    self.local.accept().await
                }, if tasks.len() < MAX_CONNECTIONS => {
                    match accepted {
                        Ok((socket, peer)) => {
                            let mut state = Connection::new(self.shared.clone(), None);
                            state.administrator = peer.uid == rtk_ipc::ADMINISTRATORS
                                && self.shared.uid != rtk_ipc::ADMINISTRATORS;
                            state.person = self.shared.person == Some(peer.uid);
                            tasks.spawn(rtk_env::log::task(rtk_env::log::Step::Listener,connection(socket, state)));
                        }
                        Err(rtk_ipc::IpcError::PeerUidMismatch { .. } | rtk_ipc::IpcError::PeerCredentials(_)) => {},
                        Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    }
                },
                accepted = async { match &self.loopback { Some((listener, guard)) => listener.socket.accept().await.map(|(socket, _)| (socket, guard.clone())), None => std::future::pending().await } }, if tasks.len() < MAX_CONNECTIONS => {
                    match accepted {
                        Ok((socket, guard)) => { tasks.spawn(rtk_env::log::task(rtk_env::log::Step::Listener,connection(socket, Connection::new(self.shared.clone(), Some(guard))))); },
                        Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    }
                }
            }
        }
        self.shared.shutdown.cancel();
        while tasks.join_next().await.is_some() {}
        while doors.join_next().await.is_some() {}
        Ok(())
    }
}
impl<E> Drop for LocalApi<E> {
    fn drop(&mut self) {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        self.shared.shutdown.cancel();
        // Do not remove a replacement installed at this path after our listener was bound.
        #[cfg(unix)]
        if std::fs::symlink_metadata(&self.socket)
            .is_ok_and(|m| (m.dev(), m.ino()) == self.socket_inode)
        {
            let _ = std::fs::remove_file(&self.socket);
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            if self.keeper.is_some() {
                let _ = std::fs::remove_file(crate::service::Service::Endpoint.keeper_socket());
            }
        }
    }
}

/// Serve what comes from inside a confined delegate's sandbox until that delegate ends. Nothing
/// outside the sandbox can take part: a machine's streams come from it alone, and behind each
/// connection to a listener the kernel names the user, this daemon's own, which the sandbox runs
/// as.
async fn serve_door<E: ApiExecutor>(door: Door, shared: Arc<Shared<E>>) {
    use crate::delegates::DoorConnections;
    let Door { live, connections } = door;
    let mut tasks = JoinSet::new();
    let state = || {
        let mut state = Connection::new(shared.clone(), None);
        state.door = Some(live.clone());
        state
    };
    let room = async |tasks: &mut JoinSet<()>| {
        while tasks.len() >= MAX_DOOR_CONNECTIONS {
            tasks.join_next().await;
        }
    };
    let serving = async {
        match connections {
            #[cfg(target_os = "linux")]
            DoorConnections::Listener {
                listener,
                namespace_init,
            } => {
                let (Ok(address), Ok(listener)) = (
                    listener.local_addr(),
                    tokio::net::TcpListener::from_std(listener),
                ) else {
                    return;
                };
                loop {
                    room(&mut tasks).await;
                    match listener.accept().await {
                        Ok((socket, peer))
                            if crate::delegates::peer_uid(namespace_init, peer, address)
                                == Some(rtk_ipc::current_user_id()) =>
                        {
                            tasks.spawn(rtk_env::log::task(
                                rtk_env::log::Step::Listener,
                                connection(socket, state()),
                            ));
                        }
                        Ok(_) => {}
                        Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    }
                    while tasks.try_join_next().is_some() {}
                }
            }
            DoorConnections::Machine(mut opened) => {
                while let Some(stream) = opened.recv().await {
                    room(&mut tasks).await;
                    tasks.spawn(rtk_env::log::task(
                        rtk_env::log::Step::Listener,
                        connection(stream, state()),
                    ));
                    while tasks.try_join_next().is_some() {}
                }
                // The machine has ended, and the delegate's end follows.
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        biased;
        () = live.ended.cancelled() => {}
        () = shared.shutdown.cancelled() => {}
        () = serving => {}
    }
    tasks.shutdown().await;
}

async fn connection<
    E: ApiExecutor,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    socket: S,
    state: Connection<E>,
) {
    let shutdown = state.shared.shutdown.clone();
    let mut delegate = state.delegate.subscribe();
    let ended = async move {
        let token = match delegate.wait_for(Option::is_some).await {
            Ok(token) => token.clone(),
            Err(_) => None,
        };
        match token {
            Some(token) => token.cancelled_owned().await,
            None => std::future::pending().await,
        }
    };
    let router = Router::new().route("/v1/operations/{operation}", post(operation::<E>));
    let router = if state.door.is_some() {
        router
    } else {
        client_routes(router)
    };
    let guard = state.guard.clone();
    let router = router.with_state(state);
    let router = match guard {
        Some(guard) => router.layer(axum::middleware::from_fn_with_state(guard, allow_origin)),
        None => router,
    };
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(32 * 1024)
        .max_headers(64);
    let served = builder.serve_connection(TokioIo::new(socket), TowerToHyperService::new(router));
    tokio::pin!(served);
    tokio::select! {
        _ = &mut served => {},
        // An ended delegate's connections close with it, whatever they are in the middle of.
        () = ended => {},
        _ = shutdown.cancelled() => {
            served.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut served).await;
        }
    }
}

/// A browser shows a page of another origin an answer, and sends it a token at all, only where the
/// server says that it may (PRD §17.5: the Origin allowlist is for frontends). Every other origin
/// and Host goes on to the refusal of [`authorize`], without such a word.
async fn allow_origin(
    State(guard): State<Arc<LoopbackHttpGuard>>,
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    let headers = request.headers();
    let origin = match (one_header(headers, "host"), one_header(headers, "origin")) {
        (Ok(host), Ok(Some(origin))) if guard.check_source(host, Some(origin)).is_ok() => {
            headers.get(header::ORIGIN).cloned()
        }
        _ => None,
    };
    let Some(origin) = origin else {
        return next.run(request).await;
    };
    let asks = request.method() == http::Method::OPTIONS
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let mut response = if asks {
        let allowed = [
            (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST"),
            (
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                "authorization, content-type, accept",
            ),
        ];
        (StatusCode::NO_CONTENT, allowed).into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    headers.append(header::VARY, http::HeaderValue::from_static("origin"));
    response
}

/// What only the daemon's clients reach.
fn client_routes<E: ApiExecutor>(router: Router<Connection<E>>) -> Router<Connection<E>> {
    let router = router
        .route(
            &format!("{}/{{operation}}", mcp::PREFIX),
            post(mcp::issue::<E>),
        )
        .route("/openapi.json", get(document::<E>))
        .route("/v1/agents", post(mint_agent::<E>))
        .route("/v1/consent-steps", post(consent_step::<E>))
        .route("/v1/security-key", post(key_step::<E>))
        .route("/v1/decisions/{proposal}", post(decide_in_shell::<E>))
        .route("/v1/agents/named/{name}", post(named_agent::<E>))
        .route("/v1/agents/{principal}/token", post(issue_agent::<E>))
        .route("/v1/authority-feeds", post(authority_feeds::<E>))
        .route("/v1/authority", post(authority_call::<E>))
        .route("/v1/agents/{principal}/revoke", post(revoke_agent::<E>));
    #[cfg(feature = "opaque")]
    let router = router
        .route(crate::roles::bridge::GRANT, post(bridge_grant::<E>))
        .route(crate::roles::bridge::REDEEM, post(bridge_redeem::<E>));
    router
}

async fn mint_agent<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    request: Request,
) -> Response {
    issue_agent_request(state, None, request).await
}
async fn issue_agent<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    Path(principal): Path<String>,
    request: Request,
) -> Response {
    let Ok(principal) = principal.parse() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    issue_agent_request(state, Some(principal), request).await
}
async fn issue_agent_request<E: ApiExecutor>(
    state: Connection<E>,
    principal: Option<rtk_types::PrincipalId>,
    request: Request,
) -> Response {
    let (caller, _) = match authorize(&state, request.headers()) {
        Ok(caller) => caller,
        Err(status) => return status.into_response(),
    };
    // Tokens are issued only over the UID-checked Unix socket, never to browser code.
    if state.guard.is_some() || caller.frontend.is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let bytes =
        match tokio::time::timeout(REQUEST_DEADLINE, to_bytes(request.into_body(), 64)).await {
            Ok(Ok(bytes)) => bytes,
            _ => return StatusCode::BAD_REQUEST.into_response(),
        };
    if bytes.as_ref() != b"{}" || !state.shared.tokens.is_active(caller.token) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let issued = match principal {
        Some(principal) => state.shared.executor.issue_agent(caller, principal).await,
        None => state.shared.executor.mint_agent(caller).await,
    };
    credential_response(issued.map(|agent| AgentCredential {
        principal: agent.principal,
        device: agent.device,
        authorization: agent.token.authorization_header(),
    }))
}
async fn named_agent<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Named {
        #[serde(default)]
        create: bool,
        #[serde(default)]
        ticket: Option<String>,
    }
    let (caller, Named { create, ticket }) = match from_shell(&state, request).await {
        Ok(input) => input,
        Err(status) => return status.into_response(),
    };
    credential_response(
        state
            .shared
            .executor
            .named_agent(caller, name, create, ticket.map(zeroize::Zeroizing::new))
            .await,
    )
}
/// The signatures of two security keys over a change of the controllers fit in it.
const SHELL_BODY: usize = 64 * 1024;
/// Authenticate a request that only a shell of this account makes, and read its small body. No
/// browser and no loopback client reaches these routes, and the catalogue does not list them.
async fn from_shell<E: ApiExecutor, T: serde::de::DeserializeOwned>(
    state: &Connection<E>,
    request: Request,
) -> std::result::Result<(ApiCaller, T), StatusCode> {
    let (caller, _) = authorize(state, request.headers())?;
    if state.guard.is_some() || caller.frontend.is_some() {
        return Err(StatusCode::FORBIDDEN);
    }
    let body =
        tokio::time::timeout(REQUEST_DEADLINE, to_bytes(request.into_body(), SHELL_BODY)).await;
    let Ok(Ok(bytes)) = body else {
        return Err(StatusCode::BAD_REQUEST);
    };
    serde_json::from_slice(&bytes)
        .map(|input| (caller, input))
        .map_err(|_| StatusCode::BAD_REQUEST)
}
/// Only these local consent steps sign with keys accessible to the whole account.
fn shell_consent(shown: Option<(rtk_types::ProposalId, String)>, effect: &str) -> Result<Value> {
    let operation = rtk_api::OperationId::ConsentLoosen;
    match shown {
        Some((decision, text)) => reported(
            operation,
            Outcome::CeremonyRequired,
            Some(decision),
            Some(&text),
        ),
        None => {
            let said = format!("{effect} ({})", crate::ceremony::SHARED_LABEL);
            reported(operation, Outcome::DurablyQueued, None, Some(&said))
        }
    }
}

/// A shell route answers with the envelope of the operation it stands for, refusals included.
fn shell_response(
    operation: rtk_api::OperationId,
    proposal: Option<rtk_types::ProposalId>,
    decided: Result<Value>,
) -> Response {
    let decided =
        decided.or_else(|error| reported(operation, error.outcome(), proposal, error.reason()));
    match decided {
        Ok(value) => json_response(value),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
async fn decide_in_shell<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    Path(proposal): Path<String>,
    request: Request,
) -> Response {
    let Ok(proposal) = proposal.parse() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let (caller, decision) = match from_shell(&state, request).await {
        Ok(input) => input,
        Err(status) => return status.into_response(),
    };
    let executor = &state.shared.executor;
    let decided = executor.decide_in_shell(caller, proposal, decision).await;
    shell_response(rtk_api::OperationId::Confirm, Some(proposal), decided)
}
async fn consent_step<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    request: Request,
) -> Response {
    let (caller, request) = match from_shell::<_, crate::consent::Request>(&state, request).await {
        Ok(input) => input,
        Err(status) => return status.into_response(),
    };
    let operation = match &request.step {
        crate::consent::Step::Review { .. } | crate::consent::Step::Reset { .. } => {
            rtk_api::OperationId::ConsentReplace
        }
        crate::consent::Step::Block { .. } => rtk_api::OperationId::ConsentNarrow,
        crate::consent::Step::LiftThread { .. } | crate::consent::Step::Widen { .. } => {
            rtk_api::OperationId::DerivativeConsentPublish
        }
        crate::consent::Step::AllowPull { .. } => rtk_api::OperationId::ConsentLoosen,
    };
    let taken = state.shared.executor.consent_step(caller, request).await;
    shell_response(operation, None, taken)
}
async fn key_step<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    request: Request,
) -> Response {
    let (caller, step) = match from_shell(&state, request).await {
        Ok(input) => input,
        Err(status) => return status.into_response(),
    };
    let taken = state.shared.executor.key_step(caller, step).await;
    shell_response(rtk_api::OperationId::Enroll, None, taken)
}
/// Take a step of enrolling a security key over the private local socket.
pub async fn key_step_locally(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    step: &crate::security_key::KeyStep,
) -> Result<Value> {
    shell_post(socket, uid, token, "/v1/security-key", step).await
}
/// Confirm a pending §4.2 device code from the person's session.
/// The digest itself selects the pending code. Treat it as private just like
/// the short code. The PIN stays with the authenticator.
pub async fn approve_by_key(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    devices: &[String],
    ticket: &str,
    selection: Value,
) -> Result<Value> {
    use crate::security_key::{Answered, KeyStep, answer};
    let code = crate::roles::enrollment::approval::read_code(
        &mut crate::secret_confirmation::DeviceInput::stdin(),
    )
    .await?;
    let digest = rtk_crypto::sha256(code.as_bytes());
    let ask = async |touch| {
        let step = KeyStep::DeviceCode {
            ticket: ticket.to_owned(),
            selection: selection.clone(),
            digest,
            touch,
        };
        key_step_locally(socket, uid, token, &step).await
    };
    let said = ask(None).await?;
    let Ok(shown) = serde_json::from_value(said.clone()) else {
        return Ok(said);
    };
    let Answered::Decided(touch) = answer(&shown, devices, false)? else {
        return Err(Error::malformed("device admission"));
    };
    ask(Some(touch)).await
}

/// Make the security keys at `devices`, or those that are plugged in, the controllers of the
/// installation's principal: the person's side of [`crate::security_key::enroll`].
pub async fn enroll_security_keys(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    devices: &[String],
    lost: Option<rtk_proto::ControllerKeyId>,
) -> Result<Value> {
    use crate::security_key::{KeyAnswer, KeyStep, credentials, touched};
    let said = key_step_locally(socket, uid, token, &KeyStep::Held).await?;
    let Ok(KeyAnswer::Held(held)) = serde_json::from_value(said.clone()) else {
        return Ok(said);
    };
    let plan = KeyStep::Plan {
        keys: credentials(devices, &held)?,
        replaces: lost,
    };
    let said = key_step_locally(socket, uid, token, &plan).await?;
    let Ok(KeyAnswer::Plan { plan, touches }) = serde_json::from_value(said.clone()) else {
        return Ok(said);
    };
    let signatures = touched(devices, &touches)?;
    key_step_locally(socket, uid, token, &KeyStep::Carry { plan, signatures }).await
}
/// A statement that a security key signed, to be given to the command that asked for it.
pub fn signed_statement(signed: &rtk_proto::SignedControllerStatement) -> Result<Value> {
    let statement =
        rtk_api::dto::Rce::new(signed).map_err(|_| Error::malformed("controller statement"))?;
    Ok(serde_json::json!({ "statement": statement }))
}
/// Take a step about the consent of the caller's principal over the private local socket.
pub async fn consent_locally(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    request: &crate::consent::Request,
) -> Result<Value> {
    shell_post(socket, uid, token, "/v1/consent-steps", request).await
}
async fn shell_post(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    path: &str,
    input: &impl serde::Serialize,
) -> Result<Value> {
    let payload = serde_json::to_vec(input).map_err(|_| Error::malformed("shell decision"))?;
    let (status, _, body) = local_post(
        socket,
        uid,
        token,
        path,
        "application/json",
        zeroize::Zeroizing::new(payload),
        1024 * 1024,
    )
    .await?;
    if !status.is_success() {
        return Err(Error::denied("shell decision"));
    }
    serde_json::from_slice(&body).map_err(|_| Error::malformed("decision response"))
}
/// Who the people are that `decision` names by nothing but their IDs, for its person to read beside it.
async fn who_they_are(
    runtime: &crate::endpoint::EndpointRuntime,
    decision: &rtk_sdk::TypedDecision,
) -> Result<String> {
    let mut who = String::new();
    for principal in crate::ceremony::people(decision) {
        let is = runtime.endpoint().who(principal).await;
        let is = is.map_err(crate::ops::domain)?;
        if who.is_empty() {
            who.push_str(
                "Local hints only (not covered by the code). Verify the IDs independently.\n",
            );
        }
        who.push_str(&format!("  {is}.\n"));
    }
    Ok(who)
}

/// Show or carry out a person's decision over the private local socket.
pub async fn decide_locally(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    proposal: rtk_types::ProposalId,
    decision: &crate::ceremony::ShellDecision,
) -> Result<Value> {
    let path = format!("/v1/decisions/{proposal}");
    shell_post(socket, uid, token, &path, decision).await
}
fn credential_response(issued: Result<AgentCredential>) -> Response {
    match issued {
        Ok(agent) => {
            let value = serde_json::json!({ "principal": agent.principal, "device": agent.device, "authorization": agent.authorization.as_str() });
            let mut response = json_response(value);
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            response
        }
        Err(Error::Agents(reason)) => {
            let mut response = json_response(serde_json::json!({ "reason": reason }));
            *response.status_mut() = StatusCode::LOCKED;
            response
        }
        Err(Error::Explained {
            outcome: outcome @ (Outcome::PolicyDenied | Outcome::Overloaded),
            reason,
        }) => {
            // A family limit or the parent's standing is not a local authentication failure.
            let mut response =
                json_response(serde_json::json!({ "outcome": outcome, "reason": reason }));
            *response.status_mut() = StatusCode::LOCKED;
            response
        }
        Err(error) => match error.outcome() {
            Outcome::PolicyDenied => StatusCode::FORBIDDEN.into_response(),
            Outcome::Overloaded => StatusCode::TOO_MANY_REQUESTS.into_response(),
            Outcome::NotFound => StatusCode::NOT_FOUND.into_response(),
            Outcome::Malformed => StatusCode::BAD_REQUEST.into_response(),
            Outcome::NotAdmitted => StatusCode::CONFLICT.into_response(),
            _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        },
    }
}
async fn revoke_agent<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    Path(principal): Path<String>,
    request: Request,
) -> Response {
    let (caller, _) = match authorize(&state, request.headers()) {
        Ok(caller) => caller,
        Err(status) => return status.into_response(),
    };
    if state.guard.is_some() || caller.frontend.is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(principal) = principal.parse() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match state.shared.executor.revoke_agent(caller, principal).await {
        Ok(()) => json_response(serde_json::json!({ "status": "completed" })),
        Err(_) => StatusCode::FORBIDDEN.into_response(),
    }
}

fn one_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> std::result::Result<Option<&'a str>, StatusCode> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    first
        .map(|value| value.to_str().map_err(|_| StatusCode::BAD_REQUEST))
        .transpose()
}
fn authorize<E>(
    state: &Connection<E>,
    headers: &HeaderMap,
) -> std::result::Result<(ApiCaller, [u8; 32]), StatusCode> {
    let authorization = one_header(headers, "authorization")?;
    if let Some(guard) = &state.guard {
        guard
            .check(
                authorization,
                one_header(headers, "host")?,
                one_header(headers, "origin")?,
            )
            .map_err(|error| match error {
                rtk_ipc::IpcError::HostRejected | rtk_ipc::IpcError::InvalidLoopbackHost => {
                    StatusCode::MISDIRECTED_REQUEST
                }
                rtk_ipc::IpcError::OriginRejected => StatusCode::FORBIDDEN,
                _ => StatusCode::UNAUTHORIZED,
            })?;
    }
    let token = state
        .shared
        .tokens
        .verify_authorization(authorization.ok_or(StatusCode::UNAUTHORIZED)?)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let frontend = match one_header(headers, "origin")? {
        None => None,
        Some(origin) => {
            let source = match &state.guard {
                Some(guard) if origin == format!("http://{}", guard.expected_host()) => {
                    crate::frontend::FrontendSource::SignedLocalBundle(
                        guard
                            .expected_host()
                            .parse()
                            .map_err(|_| StatusCode::BAD_REQUEST)?,
                    )
                }
                _ => crate::frontend::FrontendSource::HostOrigin,
            };
            Some(crate::frontend::classify_frontend(source).map_err(|_| StatusCode::FORBIDDEN)?)
        }
    };
    let caller = ApiCaller {
        uid: state.shared.uid,
        token,
        frontend,
        administrator: state.administrator,
        person: state.person,
    };
    // The token's registry ID may be reused after a restart. Bind staging to the actual
    // authenticated credential without retaining it; scheme capitalization is immaterial.
    let credential = authorization
        .ok_or(StatusCode::UNAUTHORIZED)?
        .get(7..)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let encoded = zeroize::Zeroizing::new(
        [caller.uid.to_be_bytes().as_slice(), credential.as_bytes()].concat(),
    );
    let scope = rtk_crypto::sha256(&encoded);
    Ok((caller, scope))
}
async fn document<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    request: Request,
) -> Response {
    if let Err(status) = authorize(&state, request.headers()) {
        return status.into_response();
    }
    json_response(rtk_api::openapi())
}

/// Construct a validated reported response without replacing the exact outcome string. A
/// ceremony refusal must name its proposal; an overload must name a retry delay.
pub fn reported(
    operation: OperationId,
    outcome: Outcome,
    proposal: Option<rtk_types::ProposalId>,
    reason: Option<&str>,
) -> Result<Value> {
    reported_with_retry(operation, outcome, proposal, reason, None)
}

/// The answer that states why `operation` was refused with `error`.
pub fn refusal(operation: OperationId, error: &Error) -> Result<Value> {
    reported_with_retry(
        operation,
        error.outcome(),
        error.proposal(),
        error.reason(),
        error.retry_after(),
    )
}

/// The operation did what was asked, with `result`, and `reason` says what is left to do about it.
pub(crate) fn done_but<T: serde::Serialize>(
    operation: OperationId,
    result: T,
    reason: &str,
) -> Result<Value> {
    reported_result(operation, Outcome::DurablyQueued, result, reason)
}

/// Keep an issued reference with the exact outcome, even when acceptance is uncertain.
pub(crate) fn reported_result<T: serde::Serialize>(
    operation: OperationId,
    outcome: Outcome,
    result: T,
    reason: &str,
) -> Result<Value> {
    let mut value = reported(operation, outcome, None, Some(reason))?;
    value["reply"]["result"] =
        serde_json::to_value(result).map_err(|_| Error::malformed("API result serialization"))?;
    validate(operation, &value)?;
    Ok(value)
}

pub(crate) fn reported_with_retry(
    operation: OperationId,
    outcome: Outcome,
    proposal: Option<rtk_types::ProposalId>,
    reason: Option<&str>,
    retry: Option<rtk_types::DurationMs>,
) -> Result<Value> {
    let value = serde_json::json!({
        "operation": operation, "schema": operation.spec().schema_id(),
        "reply": { "status": "reported", "outcome": outcome,
            "result": null, "proposal_id": proposal,
            "retry_after": retry.or_else(|| (outcome == Outcome::Overloaded).then(|| rtk_types::DurationMs::from_millis(100))),
            "reason": reason }
    });
    if let Err(error) = validate(operation, &value) {
        // The caller must learn of the refusal, and whoever reads the log of which one it was.
        rtk_env::log::failure(rtk_env::log::Step::Api, &outcome);
        return Err(error);
    }
    Ok(value)
}
pub fn completed<T: serde::Serialize>(operation: OperationId, result: T) -> Result<Value> {
    let result =
        serde_json::to_value(result).map_err(|_| Error::malformed("API result serialization"))?;
    let value = serde_json::json!({ "operation": operation, "schema": operation.spec().schema_id(), "reply": { "status": "completed", "result": result } });
    validate(operation, &value)?;
    Ok(value)
}
fn validate(operation: OperationId, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error::malformed("API response"))?;
    if bytes.len() > MAX_JSON_BYTES {
        return Err(Error::malformed("API response size"));
    }
    operation
        .spec()
        .validate_response(&bytes)
        .map_err(|_| Error::malformed("API response contract"))
}
fn json_response(value: Value) -> Response {
    match serde_json::to_vec(&value) {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            bytes,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
async fn execute<E: ApiExecutor>(
    state: &Connection<E>,
    asking: &Asking,
    request: rtk_api::Request,
) -> Result<Value> {
    let id = request.operation();
    let answer = async {
        match asking {
            Asking::Client((caller, scope)) => {
                CALLER
                    .scope(
                        *caller,
                        TRANSFER_SCOPE.scope(
                            *scope,
                            // Keep opaque executor futures out of the task-local poll frames.
                            Box::pin(state.shared.executor.execute(*caller, request)),
                        ),
                    )
                    .await
            }
            Asking::Delegate(live) => Box::pin(crate::ops::delegate::serve(live, request)).await,
        }
    };
    // Founding an installation goes on as long as it gets on.
    let deadline = match id {
        rtk_api::OperationId::Up => crate::supervisor::START_PATIENCE,
        OperationId::Enroll => ENROLL_DEADLINE,
        OperationId::CallStart if rtk_env::failpoint!("calls.short_request").is_err() => {
            Duration::from_secs(3)
        }
        _ => secret_deadline(id).unwrap_or(REQUEST_DEADLINE),
    };
    let span = rtk_env::log::Span::begin(rtk_env::log::Step::Api, Some(deadline));
    let result = tokio::time::timeout(deadline, answer).await;
    let value = match result {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => refusal(id, &error)?,
        Err(_) if id == OperationId::Enroll => {
            reported(id, Outcome::TimedOut, None, Some(ENROLL_TIMEOUT))?
        }
        // Both paste waits together can reach the outer deadline.
        Err(_) if id == OperationId::Paste => reported(
            id,
            Outcome::TimedOut,
            None,
            Some(crate::ops::link::PASTE_TIMEOUT),
        )?,
        // Dropping the worker's caller does not prove the start never left.
        Err(_) if id == OperationId::CallStart => {
            reported(id, Outcome::OutcomeUnknown { reason: None }, None, None)?
        }
        Err(_) => reported(id, Outcome::TimedOut, None, None)?,
    };
    validate(id, &value)?;
    let outcome = value["reply"]["outcome"]
        .as_str()
        .and_then(|v| v.parse::<Outcome>().ok());
    if let Some(outcome) = &outcome {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Policy,
            "operation returned a refusal",
            outcome
        );
    }
    span.finish(outcome.as_ref());
    Ok(value)
}
/// The delegate a request names, if it came the way that delegate's requests come. No page in a
/// browser is one, and neither is a client of the opt-in loopback listener.
fn delegate<E: ApiExecutor>(state: &Connection<E>, headers: &HeaderMap) -> Option<Arc<Live>> {
    if state.guard.is_some() || headers.contains_key(header::ORIGIN) {
        return None;
    }
    let authorization = one_header(headers, "authorization").ok()??;
    one_header(headers, "host").ok()??;
    state
        .shared
        .executor
        .delegates()?
        .named(authorization, state.door.as_ref())
}
async fn operation<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    Path(name): Path<String>,
    request: Request,
) -> Response {
    use rtk_env::log::{self, Context, Step, Story};
    let story = request
        .headers()
        .get(rtk_api::LOCAL_STORY)
        .and_then(|v| v.to_str().ok())
        .and_then(Story::local);
    let context = Context::incoming(story);
    let context = match rtk_api::operation(&name) {
        Ok(spec) => rtk_api::operation_context(spec.id, context),
        Err(_) => context,
    };
    context
        .scope(async {
            let response = serve_operation(state, name, request).await;
            let status = response.status();
            if !status.is_success() {
                let (step, outcome) = match status {
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                        (Step::Authentication, Outcome::PolicyDenied)
                    }
                    StatusCode::REQUEST_TIMEOUT => (Step::Deadline, Outcome::TimedOut),
                    StatusCode::INTERNAL_SERVER_ERROR => (Step::Api, Outcome::Failed),
                    _ => (Step::Api, Outcome::Malformed),
                };
                log::note!(
                    Refused,
                    step,
                    "local API rejected the request",
                    status = status.as_u16(),
                    outcome
                );
            }
            response
        })
        .await
}

async fn serve_operation<E: ApiExecutor>(
    state: Connection<E>,
    name: String,
    request: Request,
) -> Response {
    let invocation = match mcp::Invocation::take(&state, request.headers()).await {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    let asking = match &invocation {
        Some(grant) => Asking::Client(grant.caller()),
        None if let Some(live) = delegate(&state, request.headers()) => Asking::Delegate(live),
        None if state.door.is_some() => return StatusCode::UNAUTHORIZED.into_response(),
        None => match authorize(&state, request.headers()) {
            Ok(caller) => Asking::Client(caller),
            Err(status) => return status.into_response(),
        },
    };
    if let Asking::Client((caller, _)) = &asking
        && let Some(frontend) = caller.frontend
    {
        let (ack, notice) = match frontend {
            crate::frontend::FrontendClass::HostTrusting => (
                "host-trusting",
                "Host-trusting browser. Whoever serves this page can change its code and read or change sealed content. Do not use it for host-confidential spaces.",
            ),
            crate::frontend::FrontendClass::LocallyInstalledBundle => (
                "local-bundle",
                "This local bundle trusts the installed daemon and its release signers to handle sealed content.",
            ),
        };
        if !matches!(one_header(request.headers(),"rtk-browser-notice"),Ok(Some(value)) if value==ack)
        {
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Policy,
                "waiting for browser trust disclosure before first operation"
            );
            return (StatusCode::PRECONDITION_REQUIRED,json_response(serde_json::json!({
                "notice":notice,"served_by":request.headers().get(header::ORIGIN).and_then(|v|v.to_str().ok()),
                "acknowledge_after_display":ack
            }))).into_response();
        }
    }
    let spec = match rtk_api::operation(&name) {
        Ok(spec) => spec,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let watch = spec.streaming
        && request
            .headers()
            .get(header::ACCEPT)
            .is_some_and(|accept| accept == "text/event-stream");
    if request
        .headers()
        .get(header::CONTENT_TYPE)
        .is_none_or(|value| {
            value.to_str().ok().is_none_or(|value| {
                value
                    .split(';')
                    .next()
                    .is_none_or(|v| v.trim() != "application/json")
            })
        })
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let (parts, body) = request.into_parts();
    let bytes = match tokio::time::timeout(REQUEST_DEADLINE, to_bytes(body, MAX_JSON_BYTES)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    if let Asking::Delegate(live) = &asking {
        if !live.signed(&parts, &bytes) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        state.delegate.send_replace(Some(live.ended.clone()));
    }
    let grant_expires = if let Some(grant) = invocation {
        match grant.verify(&state, name, bytes.clone()).await {
            Ok(expiry) => Some(expiry),
            Err(status) => return status.into_response(),
        }
    } else {
        None
    };
    let request = match spec.decode_request(&bytes) {
        Ok(request) => request,
        Err(error) if matches!(error.outcome(), Outcome::BoundViolated { .. }) => {
            return match reported(spec.id, error.outcome(), None, None) {
                Ok(value) => json_response(value),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
        }
        // Refused before anything was submitted, as the status says. The body says what to send.
        Err(error) => {
            let help = spec.argument_help(&bytes);
            return match reported(spec.id, error.outcome(), None, Some(&help)) {
                Ok(value) => (StatusCode::BAD_REQUEST, json_response(value)).into_response(),
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
        }
    };
    // An outside MCP client holds a scope for this tool, which does not say that it starts
    // programs here. Like a page in a browser, it may not.
    if grant_expires.is_some()
        && matches!(&request, rtk_api::Request::DelegateCreate(input) if input.program.is_some())
    {
        return match reported(
            spec.id,
            Outcome::PolicyDenied,
            None,
            Some("a remote MCP client starts no local program"),
        ) {
            Ok(value) => json_response(value),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }
    // A token may have been revoked while a slow client was uploading its body.
    if !asking.active(&state) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let changes = match &asking {
        Asking::Client(_) => state.shared.executor.changes(),
        Asking::Delegate(live) => live.changes(),
    };
    let value = match execute(&state, &asking, request).await {
        Ok(value) => value,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if !watch {
        return json_response(value);
    }
    let context = rtk_env::log::Context::current();
    let events = stream::unfold(
        (state, changes, Some(value), bytes, asking, false),
        move |(state, mut changes, initial, arguments, asking, ended)| async move {
            if ended {
                return None;
            }
            let active = || {
                asking.active(&state)
                    && grant_expires
                        .is_none_or(|end| rtk_env::Clock::now(&rtk_env::SystemClock) < end)
            };
            let value = if !active() {
                Ok(None)
            } else if let Some(value) = initial {
                Ok(Some(value))
            } else {
                let expiry = async {
                    if let Some(end) = grant_expires {
                        let left = end.saturating_since(rtk_env::Clock::now(&rtk_env::SystemClock));
                        tokio::time::sleep(Duration::from_millis(left.as_millis())).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                tokio::pin!(expiry);
                tokio::select! {
                    biased;
                    _ = state.shared.shutdown.cancelled() => Ok(None),
                    _ = &mut expiry => Ok(None),
                    changed = changes.changed() => {
                        if changed.is_err() || !active() {
                            Ok(None)
                        } else if let Ok(request) = spec.decode_request(&arguments) {
                            tokio::select! {
                                _ = state.shared.shutdown.cancelled() => Ok(None),
                                _ = &mut expiry => Ok(None),
                                result = context.scope(execute(&state, &asking, request)) => result.map(|value| active().then_some(value)),
                            }
                        } else {
                            Err(Error::malformed("SSE request contract"))
                        }
                    },
                    _ = tokio::time::sleep(STREAM_HEARTBEAT) => {
                        if active() {
                            return Some((Ok::<_, Error>(Bytes::from_static(b": keepalive\n\n")), (state, changes, None, arguments, asking, false)));
                        }
                        Ok(None)
                    }
                }
            };
            let (event, ended) = match value {
                Ok(Some(value)) => (sse_frame(value), false),
                Ok(None) => (Ok(Bytes::from_static(rtk_api::SSE_END.as_bytes())), true),
                Err(error) => (Err(error), true),
            };
            Some((event, (state, changes, None, arguments, asking, ended)))
        },
    );
    (
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(events),
    )
        .into_response()
}

fn sse_frame(value: Value) -> Result<Bytes> {
    let response: rtk_api::dto::Response<Value> =
        serde_json::from_value(value).map_err(|_| Error::malformed("SSE response contract"))?;
    rtk_api::encode_sse_response(&response)
        .map(Bytes::from)
        .map_err(|_| Error::malformed("SSE event bounds or contract"))
}

/// Deliver an authenticated authority snapshot to this caller's endpoint. The SDK checks the
/// broker signature, head monotonicity and signed observation time; a caller supplies no trust.
pub async fn sync_local_authority(
    socket: &FsPath,
    uid: u32,
    token: &rtk_ipc::BearerToken,
    feeds: &rtk_proto::Signed<rtk_sdk::AuthorityFeeds>,
) -> Result<()> {
    let artifact =
        rtk_api::dto::Rce::new(feeds).map_err(|_| Error::malformed("authority feeds"))?;
    let body = serde_json::to_vec(&artifact).map_err(|_| Error::malformed("authority feeds"))?;
    let value = local_agent_control(socket, uid, token, "/v1/authority-feeds", body).await?;
    if let Some(outcome) = value.get("outcome") {
        return Err(Error::refused(
            serde_json::from_value(outcome.clone())
                .map_err(|_| Error::malformed("authority outcome"))?,
            "authority feeds",
        ));
    }
    Ok(())
}
async fn authority_feeds<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    request: Request,
) -> Response {
    let (caller, _) = match authorize(&state, request.headers()) {
        Ok(caller) => caller,
        Err(status) => return status.into_response(),
    };
    let bytes = match tokio::time::timeout(
        REQUEST_DEADLINE,
        to_bytes(request.into_body(), MAX_JSON_BYTES),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let artifact: rtk_api::dto::Rce<rtk_proto::Signed<rtk_sdk::AuthorityFeeds>> =
        match serde_json::from_slice(&bytes) {
            Ok(artifact) => artifact,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
    let feeds = match artifact.decode() {
        Ok(feeds) => feeds,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    match state
        .shared
        .executor
        .apply_authority_feeds(caller, feeds)
        .await
    {
        Ok(()) => json_response(serde_json::json!({ "status": "completed" })),
        Err(error) => json_response(serde_json::json!({ "outcome": error.outcome() })),
    }
}

/// A separate registry makes a bridge grant unusable as a daemon client credential.
#[cfg(feature = "opaque")]
async fn bridge_grant<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    request: Request,
) -> Response {
    let Ok((caller, _)) = authorize(&state, request.headers()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if state.guard.is_some() || caller.frontend.is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(Some(body)) = tokio::time::timeout(
        REQUEST_DEADLINE,
        read_private(request.into_body(), 32, None),
    )
    .await
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(digest) = <[u8; 32]>::try_from(body.as_slice()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut grants = state.shared.bridge.lock().await;
    let BridgeGrants { tokens, pending } = &mut *grants;
    let now = tokio::time::Instant::now();
    pending.retain(|id, (_, _, expiry)| {
        if *expiry > now {
            return true;
        }
        tokens.revoke(*id);
        false
    });
    if pending.len() >= MAX_CONNECTIONS {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Ok(token) = tokens.mint(&mut rtk_crypto::OsRng) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    pending.insert(token.id(), (caller, digest, now + REQUEST_DEADLINE));
    let bytes = zeroize::Zeroizing::new(token.authorization_header().as_str().as_bytes().to_vec());
    private_response(bytes)
}

#[cfg(feature = "opaque")]
async fn bridge_redeem<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    request: Request,
) -> Response {
    if state.guard.is_some() || request.headers().contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(Some(value)) = one_header(request.headers(), "authorization") else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let (caller, digest, expires) = {
        let mut grants = state.shared.bridge.lock().await;
        let Ok(id) = grants.tokens.verify_authorization(value) else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        grants.tokens.revoke(id);
        let Some(grant) = grants.pending.remove(&id) else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        grant
    };
    let Ok(Some(body)) = tokio::time::timeout_at(
        expires,
        read_private(request.into_body(), crate::roles::bridge::LIMIT, None),
    )
    .await
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if tokio::time::Instant::now() >= expires
        || !state.shared.tokens.is_active(caller.token)
        || rtk_crypto::sha256(&body) != digest
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let call = match crate::roles::bridge::authority_frame(&body) {
        Ok(call) => call,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let executor = &state.shared.executor;
    let Ok(wire) = executor.authority_call(caller, call.frame).await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Some((platform, registration)) = call.preferences else {
        return private_response(wire);
    };
    match crate::roles::bridge::preferences_reply(
        executor.bridge_state(),
        platform,
        registration,
        &wire,
    )
    .await
    {
        Ok(reply) => private_response(reply),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub(crate) fn private_response(reply: zeroize::Zeroizing<Vec<u8>>) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Bytes::from_owner(reply),
    )
        .into_response()
}

/// The authority service takes binary frames that can carry enrollment bearers and OPAQUE
/// messages, so it is served only to the UID-checked socket and never to browser code.
async fn authority_call<E: ApiExecutor>(
    State(state): State<Connection<E>>,
    request: Request,
) -> Response {
    let (caller, _) = match authorize(&state, request.headers()) {
        Ok(caller) => caller,
        Err(status) => return status.into_response(),
    };
    if state.guard.is_some() || caller.frontend.is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    // The frame is read once into its own zeroizing allocation, whose size the sender announces.
    let announced = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<usize>().ok());
    let Some(announced) = announced else {
        return StatusCode::LENGTH_REQUIRED.into_response();
    };
    let frame = match tokio::time::timeout(
        REQUEST_DEADLINE,
        read_private(
            request.into_body(),
            rtk_ipc::MAX_FRAME_SIZE,
            Some(announced),
        ),
    )
    .await
    {
        Ok(Some(bytes)) => bytes,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    match state.shared.executor.authority_call(caller, frame).await {
        Ok(reply) => private_response(reply),
        Err(error) => json_response(serde_json::json!({ "outcome": error.outcome() })),
    }
}

#[cfg(test)]
mod private_body_tests {
    /// An operation that did what was asked can say what is left to do about it: the answer to a
    /// device's removal carries both, and its client reads both.
    #[test]
    fn a_removal_answers_with_its_commit_and_what_it_leaves_open() {
        let committed = rtk_api::dto::Committed {
            generation: rtk_types::Generation(3),
            seq: rtk_types::Seq(7),
        };
        let answer =
            super::done_but(super::OperationId::DeviceRevoke, committed, "change it").unwrap();
        let answer: rtk_api::dto::Response<rtk_api::dto::Committed> =
            serde_json::from_slice(&serde_json::to_vec(&answer).unwrap()).unwrap();
        let rtk_api::dto::Reply::Reported {
            outcome,
            result: Some(result),
            reason: Some(reason),
            ..
        } = answer.reply
        else {
            panic!("a report with its result")
        };
        assert_eq!(outcome, rtk_types::Outcome::DurablyQueued);
        assert_eq!(result.seq, rtk_types::Seq(7));
        assert_eq!(reason, "change it");
    }

    use super::*;
    use futures::stream;

    fn chunked(total: usize, chunk: usize) -> Body {
        let chunks: Vec<std::result::Result<Vec<u8>, std::io::Error>> =
            (0..total / chunk).map(|_| Ok(vec![7; chunk])).collect();
        Body::from_stream(stream::iter(chunks))
    }

    #[tokio::test]
    async fn a_private_body_is_read_into_one_allocation_of_its_announced_size() {
        // Growing a buffer would leave each smaller, unwiped copy behind; the read never grows.
        let bytes = read_private(chunked(100 * 1024, 1024), 1024 * 1024, Some(100 * 1024))
            .await
            .unwrap();
        assert_eq!((bytes.len(), bytes.capacity()), (100 * 1024, 100 * 1024));
    }

    #[tokio::test]
    async fn a_private_body_is_read_whole_whether_or_not_its_frames_can_be_wiped() {
        // An exclusive frame is wiped after it is copied, never before; a frame another handle
        // can see is copied and left as it is.
        let seen = Bytes::from(vec![5; 64]);
        let frames: Vec<std::result::Result<Bytes, std::io::Error>> = vec![
            Ok(Bytes::from(vec![7; 64])),
            Ok(seen.clone()),
            Ok(Bytes::from(vec![9; 64])),
        ];
        let body = Body::from_stream(stream::iter(frames));
        let read = read_private(body, 1024, Some(192)).await.unwrap();
        let expected: Vec<u8> = [[7; 64], [5; 64], [9; 64]].concat();
        assert_eq!(*read, expected);
        assert_eq!(seen[..], [5; 64], "memory another handle sees is untouched");
    }

    #[tokio::test]
    async fn a_private_body_over_its_bound_or_its_announcement_is_refused() {
        assert!(
            read_private(chunked(4000, 1000), 3999, Some(1))
                .await
                .is_none()
        );
        assert!(
            read_private(chunked(4000, 1000), 8000, Some(8001))
                .await
                .is_none()
        );
        assert!(
            read_private(chunked(4000, 1000), 4000, None)
                .await
                .is_some()
        );
    }
}
