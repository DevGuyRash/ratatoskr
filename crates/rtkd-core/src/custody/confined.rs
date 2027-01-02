//! What an ordinary Linux install's custodian earns for the daemon's own work (PRD §17.5 "Linux,
//! user install", §7.11, §25 F2).
//!
//! The custodian runs as the user whose agents it is kept from, so its keys are out of reach only of
//! an agent that the launcher confines. Each use for such an agent is judged by that agent alone
//! ([`super::Confined`]). What the daemon does by itself, and what it publishes of its custodian for
//! others to share secrets with, rests on every agent of this account. It is SC-2 while all of this
//! was seen here, and SC-3 with the reason as soon as one of it is not:
//!
//! - the launcher's whole construction works on this machine;
//! - every agent of the installation is configured to be started by the launcher, confined, in a
//!   workspace apart from the daemon's files, and in no other way ([`outside`]);
//! - no program outside confinement acted as one of them since the custodian's key was made. One that
//!   did could have read the key, so only a new key brings the class back;
//! - the release signers recorded that the harness proved this construction with this build;
//! - the statement's digest is in the custodian key's KT entry.
//!
//! The owner's own token stands for the operator. A program that uses it is not told apart from them
//! (§4.9), which is why the class is `declared`.
//!
//! When the class ends, what the custodian took in stays there: confined agents go on using it in
//! their own cells, and it can be revoked and burned. The daemon's own uses are refused, others find
//! SC-3 in KT and send nothing more, and what was on its way waits sealed.
//!
//! A bridge is a daemon of its own that starts no agents. It takes the word of the daemon that does,
//! which that one renews in its state directory.
use super::{Confined, CustodianInfo, decode, domain};
use crate::{
    Error, Result,
    api::AgentDirectory,
    config::{AgentConfig, ConfigStore, DaemonConfig},
    endpoint::EndpointRuntime,
};
use rtk_crypto::X25519Public;
use rtk_custodian::CONFINEMENT;
use rtk_env::log::{Step, note};
use rtk_env::{Clock, SystemClock};
use rtk_sdk::installation::ConformanceRecord;
use rtk_types::{CustodianClass, DurationMs, PrincipalId, Timestamp, X2Withheld};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::{Duration, Instant},
};

/// In a bridge's state directory, that of the daemon whose agents run under the same account.
const BESIDE: &str = "agents-beside.rce";
/// What this daemon last saw of its agents.
const WORD: &str = "agents-confined.rce";
/// How long a probe of the launcher's construction stands for the next.
const PROBED: Duration = Duration::from_secs(300);
/// How long a word stands for a daemon beside this one, which renews it every half minute.
const FRESH: DurationMs = DurationMs::from_secs(90);
/// How long the same word stands before it is written again.
const KEPT: DurationMs = DurationMs::from_secs(25);
/// How often the same news of an unconfined program is written.
const RENEWED: DurationMs = DurationMs::from_secs(5);
const MAX_WORD: u64 = 1024 * 1024;

/// Why X2 is withheld: for the log, and for people.
type Lack = (X2Withheld, String);

#[derive(Clone, Default, Serialize, Deserialize)]
struct Word {
    at: Timestamp,
    /// Why some agent of this account may not be confined.
    lacks: Option<String>,
    workspaces: Vec<PathBuf>,
    /// When a program outside confinement last acted as an agent, and which.
    exposed: Option<(Timestamp, String)>,
    /// The custodian's key, and when this daemon first saw it.
    key: Option<(X25519Public, Timestamp)>,
    /// Whether KT carried SC-2 for this custodian, so that others may have sealed secrets to it.
    stated: bool,
}

struct Watched {
    endpoint: Arc<EndpointRuntime>,
    agents: AgentDirectory,
    config: ConfigStore,
}

#[derive(Default)]
struct Standing {
    word: Word,
    accepted: Option<[u8; 32]>,
    published: Option<[u8; 32]>,
    certified: Option<(X25519Public, bool)>,
    /// Whether the word could not be written, so that the next round writes it again.
    unsaved: bool,
}

pub struct ConfinedPeer {
    role: super::RoleHandle,
    state: PathBuf,
    /// The daemon whose agents run here, for a bridge.
    beside: Option<PathBuf>,
    bridge: bool,
    watched: OnceLock<Watched>,
    standing: Mutex<Standing>,
    probed: tokio::sync::Mutex<Option<(Instant, std::result::Result<(), Lack>)>>,
}

fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let file = match rtk_crypto::private_fs::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_WORD).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}
fn write(path: &Path, value: &impl Serialize) -> Result<()> {
    use std::io::Write;
    let bytes = rtk_codec::to_vec(value).map_err(domain)?;
    let next = path.with_extension("next");
    super::remove_if_present(&next)?;
    let mut file = rtk_crypto::private_fs::create(&next)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(std::fs::rename(next, path)?)
}

/// The release signers' record that the harness proved this construction with `build`, for the
/// custodian whose state is in `state`.
pub(super) fn record(state: &Path, build: [u8; 32]) -> Result<ConformanceRecord> {
    let releases = match read(&state.join(BESIDE))? {
        Some(bytes) => decode::<PathBuf>(&bytes)?,
        None => state.to_owned(),
    };
    let missing = || Error::absent("no release-signed conformance record for this build is here");
    let database = releases.join("release.db");
    if !database.is_file() {
        return Err(missing());
    }
    let channel = rtk_kt::ReleaseChannel::reopen(database)
        .map_err(domain)?
        .ok_or_else(missing)?;
    let record: ConformanceRecord =
        decode(&read(&releases.join(crate::release::CONFORMANCE))?.ok_or_else(missing)?)?;
    record
        .check(CONFINEMENT, build, &channel.signers().map_err(domain)?)
        .map_err(|_| Error::absent("the conformance record does not cover this build"))?;
    Ok(record)
}

/// The adapter of `principal`: the installation's own agent has no name here.
fn configured<'a>(
    config: &'a DaemonConfig,
    name: Option<&str>,
    principal: PrincipalId,
) -> Option<&'a AgentConfig> {
    match name {
        None => config.agent(),
        Some(name) => config
            .agents()
            .get(&principal.to_string())
            .or_else(|| config.agents().get(name)),
    }
}

/// Why not everything that acts as `agent` is started by the launcher, confined, and whether a
/// program that is not could have acted as it already. A terminal's harness runs as the daemon's own
/// user, and a directory of files is for an agent that somebody else starts.
fn outside(agent: Option<&AgentConfig>) -> Option<(&'static str, bool)> {
    let absent = "has no `command` that the daemon starts confined";
    let Some(agent) = agent else {
        return Some((absent, false));
    };
    if !agent.confined {
        Some(("is configured with `confined = false`", true))
    } else if agent.terminal.is_some() {
        Some(("has a `terminal`, whose harness is not confined", true))
    } else if agent.file_drop.is_some() {
        Some((
            "has a `file_drop`, for an agent that the daemon does not start confined",
            true,
        ))
    } else {
        agent.command.is_none().then_some((absent, false))
    }
}

impl ConfinedPeer {
    /// Say where the daemon keeps its state that starts the agents of this account, if it is another
    /// one than the custodian's own. The custodian reads this as it starts, so it comes first.
    pub fn agents_of(state: &Path, beside: Option<&Path>) -> Result<()> {
        match beside {
            Some(beside) => write(&state.join(BESIDE), &beside),
            None => Ok(super::remove_if_present(&state.join(BESIDE))?),
        }
    }

    /// For the custodian `role` that keeps its state in `state`.
    pub fn open(role: super::RoleHandle, state: PathBuf, bridge: bool) -> Result<Self> {
        let beside = read(&state.join(BESIDE))?
            .map(|bytes| decode(&bytes))
            .transpose()?;
        // One that cannot be read says nothing good of the time before it.
        let word = match read(&state.join(WORD))
            .and_then(|bytes| bytes.map(|bytes| decode::<Word>(&bytes)).transpose())
        {
            Ok(word) => word.unwrap_or_default(),
            Err(error) => {
                note!(
                    Warn,
                    Step::Storage,
                    "what was seen of this account's agents is lost; an exposure is assumed",
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                Word {
                    exposed: Some((SystemClock.now(), "an unknown program".into())),
                    ..Default::default()
                }
            }
        };
        Ok(Self {
            role,
            state,
            beside,
            bridge,
            watched: OnceLock::new(),
            standing: Mutex::new(Standing {
                word,
                ..Default::default()
            }),
            probed: Default::default(),
        })
    }

    /// Watch the agents of this daemon from now on. Until then nothing is claimed.
    pub async fn watch(
        self: &Arc<Self>,
        endpoint: Arc<EndpointRuntime>,
        agents: AgentDirectory,
        config: ConfigStore,
    ) {
        for (agent, _) in agents.bindings().await {
            agent.watch_confinement(self.clone());
        }
        let _ = self.watched.set(Watched {
            endpoint,
            agents,
            config,
        });
    }

    fn standing(&self) -> std::sync::MutexGuard<'_, Standing> {
        self.standing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A program that the launcher does not confine acts as the agent `who`.
    pub(crate) fn unconfined(&self, who: &str) {
        let now = SystemClock.now();
        let mut standing = self.standing();
        if standing
            .word
            .exposed
            .as_ref()
            .is_some_and(|(at, _)| now < at.saturating_add(RENEWED))
        {
            return;
        }
        if standing.established().is_some() {
            note!(
                Warn,
                Step::CellConfinement,
                "an agent of this account runs outside confinement: this custodian is SC-3 from now on"
            );
        }
        standing.word.exposed = Some((now, who.to_owned()));
        self.keep(&mut standing);
    }

    /// Write the word, now or with the next round: a restart must not forget an exposure.
    fn keep(&self, standing: &mut Standing) {
        let written = write(&self.state.join(WORD), &standing.word);
        let before = std::mem::replace(&mut standing.unsaved, written.is_err());
        // Tried again at each look, and said once.
        if let Err(error) = written
            && !before
        {
            note!(
                Warn,
                Step::Storage,
                "what is seen of this account's agents is not kept",
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        }
    }

    /// Why the agents of this daemon may not all be confined, and their workspaces.
    async fn agents(&self, watched: &Watched) -> Result<(Option<Lack>, Vec<PathBuf>)> {
        let mut principals = Vec::new();
        // A person needs no agent command. An explicit [agent] on that
        // installation still runs under the primary identity (AgentWorker).
        let (running, written) = (watched.config.active()?, watched.config.written()?);
        if matches!(
            watched.endpoint.enrolls_as(),
            crate::endpoint::EnrollAs::Agent
        ) || running.agent().is_some()
            || written.agent().is_some()
        {
            principals.push((None, watched.endpoint.principal()));
        }
        for (runtime, directory) in watched.agents.bindings().await {
            principals.push((
                Some(crate::api::agent_name(&directory).unwrap_or_default()),
                runtime.principal(),
            ));
        }
        let mut lacks = None;
        let mut workspaces = Vec::new();
        for (name, principal) in principals {
            let called = match name.as_deref() {
                None => "the agent of this installation".to_owned(),
                Some("") => principal.to_string(),
                Some(name) => name.to_owned(),
            };
            // A replaced configuration waits for the next start, so both have to say it.
            for config in [&running, &written] {
                let agent = configured(config, name.as_deref(), principal);
                if let Some((reason, exposes)) = outside(agent) {
                    if exposes && std::ptr::eq(config, &running) {
                        self.unconfined(&called);
                    }
                    let withheld = if exposes {
                        X2Withheld::Unconfined
                    } else {
                        X2Withheld::NoCommand
                    };
                    lacks.get_or_insert((withheld, format!("{called} {reason}")));
                }
                if let Some(workspace) = agent.and_then(|agent| agent.workspace.as_ref()) {
                    if crate::agent::overlaps(workspace, &self.state) {
                        lacks.get_or_insert((
                            X2Withheld::WorkspaceHoldsState,
                            format!("the workspace of {called} holds the daemon's own state"),
                        ));
                    }
                    workspaces.push(workspace.clone());
                }
            }
        }
        workspaces.sort();
        workspaces.dedup();
        Ok((lacks, workspaces))
    }

    /// Whether the launcher's whole construction works here (§17.5).
    async fn probe(&self) -> std::result::Result<(), Lack> {
        let mut probed = self.probed.lock().await;
        if let Some((at, result)) = &*probed
            && at.elapsed() < PROBED
        {
            return result.clone();
        }
        let result = if crate::platform::container_detected() {
            Err((
                X2Withheld::Container,
                "this daemon runs in a container".to_owned(),
            ))
        } else {
            crate::agent::launcher_confines().await.map_err(|layer| {
                (
                    X2Withheld::Construction,
                    format!("this host cannot confine agents ({layer})"),
                )
            })
        };
        *probed = Some((Instant::now(), result.clone()));
        result
    }

    /// Why this account's agents may reach the custodian, if one may. What it finds of this daemon's
    /// own is kept for a bridge beside it.
    async fn reachable(&self) -> Option<Lack> {
        let Some(watched) = self.watched.get() else {
            return Some((X2Withheld::Starting, "the daemon is still starting".into()));
        };
        let now = SystemClock.now();
        // An agent that is not confined is noted even where the launcher confines none.
        let (found, workspaces) = match self.agents(watched).await {
            Ok(found) => found,
            Err(error) => (
                Some((X2Withheld::Configuration, error.to_string())),
                Vec::new(),
            ),
        };
        let lacks = self.probe().await.err().or(found);
        let (key, exposed) = {
            let mut standing = self.standing();
            let word = &standing.word;
            let said = lacks.as_ref().map(|(_, text)| text);
            let news = word.lacks.as_ref() != said || word.workspaces != workspaces;
            if news || word.at.saturating_add(KEPT) <= now || standing.unsaved {
                let word = &mut standing.word;
                (word.at, word.lacks, word.workspaces) = (now, said.cloned(), workspaces);
                self.keep(&mut standing);
            }
            (standing.word.key, standing.word.exposed.clone())
        };
        let others = match &self.beside {
            Some(beside) => match self.word_of(beside, now) {
                Ok(exposed) => exposed,
                Err(reason) => return Some(reason),
            },
            None if self.bridge => {
                return Some((X2Withheld::DaemonNotNamed, "the bridge's configuration does not name, as `agents_of`, the state directory of the daemon that starts this account's agents".into()));
            }
            None => None,
        };
        if lacks.is_some() {
            return lacks;
        }
        let Some((_, made)) = key else {
            return Some((
                X2Withheld::CustodianSilent,
                "the custodian has not answered yet".into(),
            ));
        };
        exposed
            .into_iter()
            .chain(others)
            .find(|(at, _)| made <= at.saturating_add(RENEWED))
            .map(|(_, who)| {
                (X2Withheld::Exposed, format!(
                    "a program outside confinement acted as {who} and could have read the custodian's key. Start that agent confined only, give the custodian a new key with `rtk custodian rotate`, and replace the secrets it held"
                ))
            })
    }

    /// What the daemon in `beside` says of its agents: the last exposure, or why this custodian is
    /// not kept from them.
    fn word_of(
        &self,
        beside: &Path,
        now: Timestamp,
    ) -> std::result::Result<Option<(Timestamp, String)>, Lack> {
        let word: Word = read(&beside.join(WORD))
            .and_then(|bytes| bytes.map(|bytes| decode(&bytes)).transpose())
            .ok()
            .flatten()
            .ok_or_else(|| {
                (
                    X2Withheld::DaemonSilent,
                    "the daemon that `agents_of` names has said nothing of its agents".to_owned(),
                )
            })?;
        if word.at.saturating_add(FRESH) < now {
            return Err((
                X2Withheld::DaemonStopped,
                "the daemon that `agents_of` names does not run".into(),
            ));
        }
        if let Some(lacks) = word.lacks {
            return Err((X2Withheld::DaemonWithholds, lacks));
        }
        if word
            .workspaces
            .iter()
            .any(|workspace| crate::agent::overlaps(workspace, &self.state))
        {
            return Err((
                X2Withheld::WorkspaceHoldsState,
                "an agent's workspace holds this bridge's own state".into(),
            ));
        }
        Ok(word.exposed)
    }

    /// Whether the statement in `info` earns SC-2 here once published.
    fn accept(&self, info: &CustodianInfo) -> Result<[u8; 32]> {
        let statement = info
            .conformance
            .verify(&info.identity.statement_key)
            .map_err(|_| Error::absent("the custodian's conformance statement is not its own"))?;
        record(&self.state, statement.build_digest)?;
        if statement.custodian_key != info.identity.custodian_key
            || statement.constructions != [CONFINEMENT]
            || statement.earned_once_published != CustodianClass::Sc2
        {
            return Err(Error::absent(
                "the custodian started before this build's conformance record was here: restart the daemon",
            ));
        }
        statement.digest().map_err(domain)
    }

    /// Why SC-2 is not in force for the daemon's own work now, if it is not.
    pub(crate) async fn shortfall(&self) -> Option<String> {
        if let Some((_, reason)) = self.reachable().await {
            return Some(reason);
        }
        if self.standing().accepted.is_none() {
            return Some(
                match self.describe().await.and_then(|info| self.accept(&info)) {
                    Ok(_) => "the custodian's conformance statement is not certified yet".into(),
                    Err(error) => error.to_string(),
                },
            );
        }
        self.standing().established().is_none().then(|| {
            "the custodian's conformance digest is not in this principal's key-transparency entry yet".into()
        })
    }

    /// Whether the agent `principal` acts only from inside the launcher's confinement (§12.6 X2). It
    /// rests on every agent of this account, which could read this device's state otherwise, and on
    /// this one having no other way to its messages: neither a terminal nor a directory of files.
    /// None while the daemon is still starting.
    pub(crate) async fn confines(&self, principal: PrincipalId) -> Option<bool> {
        let watched = self.watched.get()?;
        if let Some((reason, _)) = self.reachable().await {
            note!(
                Debug,
                Step::CellConfinement,
                "this device does not publish X2: not every agent of this account is shown to be confined",
                principal,
                reason
            );
            return Some(false);
        }
        let name = watched
            .agents
            .bindings()
            .await
            .into_iter()
            .find(|(runtime, _)| runtime.principal() == principal)
            .map(|(_, directory)| crate::api::agent_name(&directory).unwrap_or_default());
        let confined = [watched.config.active(), watched.config.written()]
            .into_iter()
            .all(|config| {
                config.is_ok_and(|config| {
                    outside(configured(&config, name.as_deref(), principal)).is_none()
                })
            });
        if !confined {
            note!(
                Debug,
                Step::CellConfinement,
                "this device does not publish X2 for an agent",
                principal,
                reason = X2Withheld::OtherAccess
            );
        }
        Some(confined)
    }

    /// The proof that whatever the daemon does by itself is kept from every agent here.
    pub(crate) async fn holds(&self) -> Option<Confined> {
        self.shortfall().await.is_none().then_some(Confined(()))
    }

    /// Whether secrets that others sent wait here for the class to come back.
    pub(crate) async fn awaits(&self) -> bool {
        self.standing().word.stated && self.holds().await.is_none()
    }

    /// The class to state for the other agents of this installation, as in force now.
    pub(crate) async fn class(&self) -> CustodianClass {
        match self.holds().await {
            Some(_) => CustodianClass::Sc2,
            None => CustodianClass::Sc3,
        }
    }

    async fn describe(&self) -> Result<CustodianInfo> {
        super::CustodianPeer::Local(self.role.clone())
            .describe()
            .await
    }

    /// Certify the custodian, at the class it earns now, for the next publication of the
    /// installation's KT entry (§4.1, §7.11).
    pub(crate) async fn certify(&self, endpoint: &rtk_sdk::Endpoint) -> Result<()> {
        let info = self.describe().await?;
        let key = info.identity.custodian_key;
        {
            let mut standing = self.standing();
            if standing.word.key.is_none_or(|(held, _)| held != key) {
                standing.word.key = Some((key, SystemClock.now()));
                self.keep(&mut standing);
            }
        }
        let accepted = match self.reachable().await {
            None => self.accept(&info).ok(),
            Some(_) => None,
        };
        {
            let mut standing = self.standing();
            if standing.accepted != accepted {
                standing.published = None;
            }
            standing.accepted = accepted;
            if standing.accepted.is_none() || standing.certified.is_none_or(|(held, _)| held != key)
            {
                standing.certified = Some((key, false));
            }
        }
        endpoint
            .certify_custodian(
                key,
                info.identity.statement_key,
                info.identity.earlier.clone(),
                match accepted {
                    Some(_) => CustodianClass::Sc2,
                    None => CustodianClass::Sc3,
                },
                info.conformance.statement.digest().map_err(domain)?,
            )
            .await
            .map_err(domain)
    }

    /// Record whether the principal's current KT entry carries what [`Self::certify`] certified.
    pub(crate) fn publication(&self, published: bool) {
        let mut standing = self.standing();
        if let Some((_, carried)) = &mut standing.certified {
            *carried = published;
        }
        standing.published = standing.accepted.filter(|_| published);
        if standing.published.is_some() && !standing.word.stated {
            standing.word.stated = true;
            self.keep(&mut standing);
        }
    }

    /// Whether the principal's KT entry was last seen to carry `key` as this custodian's.
    pub(crate) fn carries(&self, key: X25519Public) -> bool {
        self.standing().certified == Some((key, true))
    }
}

impl Standing {
    /// The statement digest both accepted and published, if they are one.
    fn established(&self) -> Option<[u8; 32]> {
        self.accepted
            .filter(|digest| self.published == Some(*digest))
    }
}
