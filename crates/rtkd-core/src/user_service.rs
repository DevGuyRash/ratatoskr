//! A user install as a service (PRD §17.5): the installed `rtkd` starts when its user logs in,
//! under that user, without privileges.
//!
//! Each platform's own per-user mechanism keeps it: a systemd user unit on Linux, a launchd agent
//! on macOS. A Windows service needs an administrator, so a Windows user install starts at logon
//! from the user's `Run` key and nothing restarts it. The commands that reach a mechanism are in
//! `manager`; everything else is the same everywhere.
//!
//! The service's token comes from a random seed kept in the state directory, readable by that user
//! alone, and it shares that token with their commands as `rtk daemon run` does. It gives them
//! nothing that user's processes lack: any of them can already start a daemon on the same state
//! (§17.5, SC-3 and X1).
use crate::{Error, Result, api};
use rtk_api::Operation;
use rtk_types::{HasOutcome as _, Outcome};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

/// How long a started service may take to answer its API.
const START: Duration = Duration::from_secs(90);
/// How long a stopping service may take to close its API.
#[cfg(windows)]
const STOP: Duration = Duration::from_secs(30);

/// The service of the user install in one state directory.
pub struct UserService {
    state: PathBuf,
    /// Names the registration: one user may have several state directories.
    name: String,
}

impl UserService {
    pub fn new(state: &Path) -> Result<Self> {
        // Derive the registration from the same directory through any alias.
        let canonical = state.canonicalize()?;
        let digest = rtk_crypto::sha256(canonical.as_os_str().as_encoded_bytes());
        // Keep verbatim Windows paths out of commands passed to other programs.
        let state = if cfg!(windows) {
            std::path::absolute(state)?
        } else {
            canonical
        };
        Ok(Self {
            name: format!("ratatoskr-{}", data_encoding::HEXLOWER.encode(&digest[..4])),
            state,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The executable `rtk install` puts in place, and the only one the service runs.
    pub fn executable(&self) -> PathBuf {
        self.state
            .join("bin")
            .join(format!("rtkd{}", std::env::consts::EXE_SUFFIX))
    }

    /// The seed of the service's credential.
    pub fn token_file(&self) -> PathBuf {
        self.state.join("service").join("token")
    }

    #[cfg(any(target_os = "macos", windows))]
    fn log(&self) -> PathBuf {
        self.state.join("service").join("rtkd.log")
    }

    /// Where the service serves its API.
    pub fn socket(&self) -> Result<PathBuf> {
        let config = self.state.join("daemon.toml");
        let directory = if config.try_exists()? {
            crate::config::DaemonConfig::load(config)?
                .socket_directory()
                .map(Path::to_owned)
        } else {
            None
        };
        Ok(directory
            .unwrap_or_else(|| self.state.join("api"))
            .join("rtkd.sock"))
    }

    /// The service's credential, by which it is told from another daemon on its state.
    pub fn authorization(&self) -> Result<Option<rtk_ipc::BearerToken>> {
        match read_token(&self.token_file()) {
            Ok(seed) => Ok(Some(api::bootstrap_token(seed)?.1.authorization_header())),
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Register the installed executable to start at login. Registering again puts back whatever
    /// is missing or was changed.
    pub fn register(&self) -> Result<()> {
        if !self.executable().is_file() {
            return Err(Error::refused(Outcome::NotFound, "installed rtkd"));
        }
        manager::available()?;
        let token = self.token_file();
        let directory = self.state.join("service");
        rtk_ipc::ensure_secure_socket_dir(&directory)?;
        // One that a full disk cut short is no credential either.
        let held = match read_token(&token) {
            Ok(_) => true,
            Err(Error::Refused { .. }) => false,
            Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        if !held {
            let mut seed = Zeroizing::new([0; 32]);
            rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut *seed)
                .map_err(|_| Error::refused(Outcome::Failed, "service credential entropy"))?;
            // Whole under its name, or not there.
            let written = token.with_extension("new");
            remove_file(&written)?;
            let mut file = rtk_crypto::private_fs::create(&written)?;
            file.write_all(&*seed)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&written, &token)?;
            rtk_crypto::private_fs::sync_directory(&directory)?;
        }
        manager::register(self)
    }

    /// Start the service if it does not run, and wait until it answers.
    pub async fn start(&self) -> Result<()> {
        if self.answers().await {
            return Ok(());
        }
        // Another daemon on this state holds its API, and the service could not take it over.
        if rtk_ipc::connect_stream(self.socket()?).await.is_ok() {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "another daemon runs on this state directory; the service starts at your next login, or with `rtk install` once that daemon has stopped",
            ));
        }
        manager::start(self)?;
        self.wait_answering().await
    }

    /// Run the executable as it now is, whether or not the service was running.
    pub async fn restart(&self) -> Result<()> {
        self.stop().await?;
        self.start().await
    }

    /// Stop the service until it is started again or its user logs in again.
    pub async fn stop(&self) -> Result<()> {
        #[cfg(not(windows))]
        return manager::stop(self);
        #[cfg(windows)]
        {
            let Some(authorization) = self.authorization()? else {
                return Ok(());
            };
            let socket = self.socket()?;
            if !self.answers().await {
                return Ok(());
            }
            // The answer may be lost as the daemon stops; its closed API is what counts.
            let _ = api::local_post(
                &socket,
                rtk_ipc::current_user_id(),
                &authorization,
                &rtk_api::ops::DaemonStop::spec().path(),
                "application/json",
                Zeroizing::new(br#"{"role":"endpoint"}"#.to_vec()),
                rtk_api::dto::MAX_JSON_BYTES,
            )
            .await;
            let deadline = tokio::time::Instant::now() + STOP;
            while rtk_ipc::connect_stream(&socket).await.is_ok() {
                if tokio::time::Instant::now() >= deadline {
                    return Err(Error::refused(Outcome::TimedOut, "stopping the service"));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok(())
        }
    }

    /// Stop the service and remove its registration, its credential and the installed
    /// executables with the release trust they pinned. The state directory keeps the identity, its
    /// keys and its messages.
    pub async fn remove(&self) -> Result<()> {
        // No update may put a program back behind this.
        let mut held = Vec::new();
        for line in lines(&self.state) {
            if line.records.is_dir() {
                held.push(crate::release::hold(&line.records)?);
            }
        }
        // A shell without the user's session bus reaches no service manager. What is registered
        // there runs on, so nothing it needs may go.
        if manager::registered(self)? {
            manager::available().map_err(|error| {
                Error::refused(
                    error.outcome(),
                    "the service is registered and this session cannot reach the service manager to stop it: run this in a login session of its user",
                )
            })?;
            self.stop().await?;
            manager::unregister(self)?;
        }
        remove_file(&self.token_file())?;
        // With each program goes what its channel pinned and accepted, and only that: the state
        // directory is also where the identity, its keys and its messages are.
        for line in lines(&self.state) {
            remove_file(&line.program)?;
            for suffix in ["", "-wal", "-shm"] {
                remove_file(&line.records.join(format!("release.db{suffix}")))?;
            }
        }
        crate::ops::gateway::forget_unused_channel(&self.state)
    }

    /// Whether this service, and no other daemon, answers on its socket.
    async fn answers(&self) -> bool {
        let (Ok(Some(authorization)), Ok(socket)) = (self.authorization(), self.socket()) else {
            return false;
        };
        api::local_post(
            &socket,
            rtk_ipc::current_user_id(),
            &authorization,
            &rtk_api::ops::DaemonStatus::spec().path(),
            "application/json",
            Zeroizing::new(b"{}".to_vec()),
            rtk_api::dto::MAX_JSON_BYTES,
        )
        .await
        .is_ok_and(|(status, _, _)| status.is_success())
    }

    async fn wait_answering(&self) -> Result<()> {
        let deadline = tokio::time::Instant::now() + START;
        while !self.answers().await {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::refused(Outcome::TargetUnavailable, manager::SILENT));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Ok(())
    }
}

/// A program that an installation takes from a release line of its own (§7.8).
struct Line {
    /// Its name, and that of its channel file.
    name: &'static str,
    /// Where `release.db` records what the channel pinned and accepted.
    records: PathBuf,
    program: PathBuf,
}

/// The programs of a user install. The cell init (§7.11) is a Linux program.
fn lines(state: &Path) -> Vec<Line> {
    let bin = state.join("bin");
    let mut lines = vec![Line {
        name: "rtkd",
        records: state.to_owned(),
        program: bin.join(format!("rtkd{}", std::env::consts::EXE_SUFFIX)),
    }];
    if cfg!(target_os = "linux") {
        lines.push(Line {
            name: crate::ops::daemon::CELL_INIT,
            records: state.join("cell-init"),
            program: bin.join(crate::ops::daemon::CELL_INIT),
        });
    }
    lines
}

/// The channel file of `line` in the package this program was started from: `bin` and `share` lie
/// side by side in every one. It is never taken from a caller, because whoever names the release
/// signers chooses the program that runs.
pub(crate) fn packaged_channel(line: &str) -> Result<Option<PathBuf>> {
    let executable = crate::process::program()?.canonicalize()?;
    let channel = executable
        .parent()
        .and_then(Path::parent)
        .map(|root| root.join(format!("share/ratatoskr/channels/{line}.rce")));
    Ok(channel.filter(|path| path.is_file()))
}

/// Put the programs of a user install in place, each as its release channel accepts it: the check
/// is the one every update passes (§7.8, §20.1). Returns what was newly verified. A program that
/// is there and still is the accepted release stays as it is; `update` brings a newer one.
pub async fn install(state: &Path) -> Result<Vec<(&'static str, crate::release::Verified)>> {
    rtk_ipc::ensure_secure_socket_dir(state)?;
    rtk_ipc::ensure_secure_socket_dir(state.join("bin"))?;
    let mut verified = Vec::new();
    for line in lines(state) {
        rtk_ipc::ensure_secure_socket_dir(&line.records)?;
        let held = crate::release::hold(&line.records)?;
        if line.program.try_exists()? {
            crate::release::installed(&line.records, &line.program).await?;
            continue;
        }
        match packaged_channel(line.name)? {
            Some(channel) => {
                let release = crate::release::refresh(&held, &channel, &line.program).await?;
                verified.push((line.name, release));
            }
            None if line.name == "rtkd" => {
                return Err(Error::refused(
                    Outcome::SignatureInvalid,
                    "nobody signed this build: it came with no release channel. Install a release, or use it without installing: `rtk --start-daemon up`",
                ));
            }
            // A release without veiled uses.
            None => {}
        }
    }
    crate::ops::gateway::keep_channel(state)?;
    Ok(verified)
}

/// The digest of the cell init that this installation's release channel accepted, for a custodian
/// that has to check the bytes it starts (§7.11).
#[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
pub(crate) fn accepted_cell_init(state: &Path) -> Result<[u8; 32]> {
    let database = state.join("cell-init").join("release.db");
    if !database.is_file() {
        return Err(Error::refused(Outcome::NotFound, "an installed cell init"));
    }
    rtk_kt::ReleaseChannel::accepted_at(&database)
        .map_err(|error| Error::refused(error.outcome(), "the cell init's release record"))?
        .map(|accepted| accepted.digest)
        .ok_or_else(|| Error::refused(Outcome::NotFound, "an installed cell init"))
}

/// Refresh the release channel (§7.8) into `destination`. When that is the daemon of the user
/// install at `state`, its other programs follow, each from the channel file beside `channel`, and
/// the service runs the accepted releases afterwards. Everything is fetched and checked before the
/// service stops, and another update of the same installation is refused until it runs again.
pub async fn update(
    state: &Path,
    channel: &Path,
    destination: &Path,
) -> Result<Vec<crate::release::Verified>> {
    let held = crate::release::hold(state)?;
    let service = UserService::new(state)?;
    let daemon = destination.canonicalize().is_ok_and(|path| {
        service
            .executable()
            .canonicalize()
            .is_ok_and(|own| own == path)
    });
    let release = crate::release::prepare(&held, channel, destination).await?;
    if !daemon {
        return Ok(vec![release.put().await?]);
    }
    let mut prepared = Vec::new();
    for line in lines(state).into_iter().filter(|line| line.name != "rtkd") {
        let offered = channel.with_file_name(format!("{}.rce", line.name));
        if !offered.is_file() {
            if line.program.try_exists()? {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Process,
                    "a program that comes with rtkd keeps its version: no channel file for it"
                );
            }
            continue;
        }
        rtk_ipc::ensure_secure_socket_dir(&line.records)?;
        let held = crate::release::hold(&line.records)?;
        prepared.push(crate::release::prepare(&held, &offered, &line.program).await?);
    }
    // The daemon last: it starts the others and may need what they bring.
    prepared.push(release);
    let runs = service.token_file().try_exists()?;
    // Windows does not replace the file of a running program.
    if cfg!(windows) && runs {
        service.stop().await?;
    }
    let placed = async {
        let mut verified = Vec::new();
        for release in prepared {
            verified.push(release.put().await?);
        }
        Ok(verified)
    }
    .await;
    if runs {
        if placed.is_ok() {
            service.restart().await?;
        } else {
            // Whatever is installed serves on. The failure to replace it is what the caller reads.
            let _ = service.start().await;
        }
    }
    placed
}

/// The seed in a private file, as `rtkd run --token-file` reads it.
pub fn read_token(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let mut file = rtk_crypto::private_fs::open(path)?;
    let mut seed = Zeroizing::new([0; 32]);
    if file.metadata()?.len() != seed.len() as u64 {
        return Err(Error::malformed("service credential"));
    }
    file.read_exact(&mut *seed)?;
    Ok(seed)
}

pub(crate) fn remove_file(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

/// `path` as text a service definition can hold.
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
fn text(path: &Path) -> Result<&str> {
    path.to_str()
        .filter(|text| !text.chars().any(char::is_control))
        .ok_or_else(|| Error::malformed("a service path must be printable UTF-8"))
}

/// Run a service manager's command. What it says when it fails goes to standard error.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn command(program: impl AsRef<std::ffi::OsStr>, arguments: &[&str]) -> std::io::Result<bool> {
    let output = std::process::Command::new(program)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .output()?;
    if !output.status.success() {
        let _ = std::io::stderr().write_all(&output.stderr);
    }
    Ok(output.status.success())
}

/// Replace a definition this user owns, whole or not at all.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn write_definition(path: &Path, contents: &str) -> Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| Error::malformed("service definition path"))?;
    std::fs::create_dir_all(directory)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(contents.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}

/// The systemd user unit. Within double quotes systemd reads C escapes and expands `%`; the `:`
/// before the executable turns the expansion of `$` off.
#[cfg(any(target_os = "linux", test))]
fn systemd_argument(path: &Path) -> Result<String> {
    let path = text(path)?;
    Ok(format!(
        "\"{}\"",
        path.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
    ))
}

/// Stage a per-key user service. The operator chooses when to enable it.
#[cfg(target_os = "linux")]
pub(crate) fn verifier_unit(state: &Path, key: rtk_crypto::VerifyingKey) -> Result<PathBuf> {
    let state = state.canonicalize()?;
    let unit = state.join(format!(
        "rtk-verifier-{}.service",
        data_encoding::HEXLOWER.encode(&key.to_bytes())
    ));
    let contents = format!(
        "[Unit]\nDescription=Ratatoskr verifier\nAfter=network-online.target\n\n[Service]\nType=exec\nExecStart=:{} verifier --state-dir {}\nRestart=on-failure\nRestartSec=2s\nUMask=0077\nLimitCORE=0\nNoNewPrivileges=true\n\n[Install]\nWantedBy=default.target\n",
        systemd_argument(&crate::process::program()?)?,
        systemd_argument(&state)?
    );
    write_definition(&unit, &contents)?;
    Ok(unit)
}

#[cfg(any(target_os = "linux", test))]
fn systemd_unit(executable: &Path, state: &Path, token: &Path) -> Result<String> {
    Ok(format!(
        "# Written by `rtk install`; `rtk install --remove` removes it.\n[Unit]\nDescription=Ratatoskr daemon\nStartLimitIntervalSec=60\nStartLimitBurst=5\n\n[Service]\nType=exec\nExecStart=:{} run --state-dir {} --token-file {} --share-token\nRestart=on-failure\nRestartSec=2s\nKillMode=mixed\nTimeoutStopSec=30s\nUMask=0077\nLimitCORE=0\nNoNewPrivileges=true\n\n[Install]\nWantedBy=default.target\n",
        systemd_argument(executable)?,
        systemd_argument(state)?,
        systemd_argument(token)?
    ))
}

/// The launchd agent.
#[cfg(any(target_os = "macos", test))]
fn launchd_agent(
    label: &str,
    executable: &Path,
    state: &Path,
    token: &Path,
    log: &Path,
) -> Result<String> {
    let string = |value: &str| {
        format!(
            "<string>{}</string>",
            value
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        )
    };
    let arguments = [
        text(executable)?,
        "run",
        "--state-dir",
        text(state)?,
        "--token-file",
        text(token)?,
        "--share-token",
    ]
    .map(string)
    .concat();
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key>{}\n<key>ProgramArguments</key><array>{arguments}</array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>Umask</key><integer>63</integer>\n<key>EnvironmentVariables</key><dict><key>{}</key>{}</dict>\n<key>StandardErrorPath</key>{}\n</dict></plist>\n",
        string(label),
        crate::kept_small::LOG_FILE,
        string(text(log)?),
        string(text(log)?)
    ))
}

/// The command a Windows logon runs, which starts the daemon without a console and ends.
#[cfg(any(windows, test))]
fn logon_command(executable: &Path, state: &Path) -> Result<String> {
    // A path cannot hold a quote on Windows, and one that ends in `\` would escape the last.
    let state = text(state)?;
    let command = format!(
        "\"{}\" start-service --state-dir \"{}\"",
        text(executable)?,
        state.trim_end_matches('\\')
    );
    // The documented limit of a `Run` value.
    if command.encode_utf16().count() > 260 {
        return Err(Error::malformed(
            "the state directory's path is too long for a logon command",
        ));
    }
    Ok(command)
}

#[cfg(target_os = "linux")]
mod manager {
    use super::{
        Error, Path, PathBuf, Result, UserService, command, remove_file, write_definition,
    };

    pub const SILENT: &str = "the service is registered but does not answer; `systemctl --user status` and `journalctl --user` say why";

    fn systemctl(arguments: &[&str], refusal: &'static str) -> Result<()> {
        let done = command("systemctl", &[&["--user", "--quiet"], arguments].concat())
            .map_err(|_| Error::absent("systemd user services"))?;
        done.then_some(()).ok_or(Error::Refused {
            outcome: super::Outcome::Failed,
            context: refusal,
        })
    }
    fn unit(service: &UserService) -> String {
        format!("{}.service", service.name)
    }
    fn definition(service: &UserService) -> Result<PathBuf> {
        let configuration = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| Some(Path::new(&std::env::var_os("HOME")?).join(".config")))
            .ok_or_else(|| Error::absent("a home directory for user services"))?;
        Ok(configuration.join("systemd/user").join(unit(service)))
    }

    pub fn registered(service: &UserService) -> Result<bool> {
        Ok(definition(service)?.try_exists()?)
    }
    pub fn available() -> Result<()> {
        match command(
            "systemctl",
            &["--user", "--quiet", "show", "--property=Version"],
        ) {
            Ok(true) => Ok(()),
            _ => Err(Error::absent(
                "this session has no systemd user manager to run a service",
            )),
        }
    }
    pub fn register(service: &UserService) -> Result<()> {
        let text =
            super::systemd_unit(&service.executable(), &service.state, &service.token_file())?;
        write_definition(&definition(service)?, &text)?;
        systemctl(&["daemon-reload"], "reloading systemd user units")?;
        systemctl(&["enable", &unit(service)], "enabling the service")
    }
    pub fn start(service: &UserService) -> Result<()> {
        // A service that failed often enough to be given up is started all the same.
        let _ = command(
            "systemctl",
            &["--user", "--quiet", "reset-failed", &unit(service)],
        );
        systemctl(&["start", &unit(service)], "starting the service")
    }
    pub fn stop(service: &UserService) -> Result<()> {
        if !registered(service)? {
            return Ok(());
        }
        systemctl(&["stop", &unit(service)], "stopping the service")
    }
    pub fn unregister(service: &UserService) -> Result<()> {
        let definition = definition(service)?;
        systemctl(&["disable", &unit(service)], "disabling the service")?;
        remove_file(&definition)?;
        systemctl(&["daemon-reload"], "reloading systemd user units")
    }
}

#[cfg(target_os = "macos")]
mod manager {
    use super::{
        Error, Path, PathBuf, Result, UserService, command, remove_file, write_definition,
    };

    pub const SILENT: &str = "the service is registered but does not answer; service/rtkd.log in the state directory says why";

    fn launchctl(arguments: &[&str], refusal: &'static str) -> Result<()> {
        command("/bin/launchctl", arguments)?
            .then_some(())
            .ok_or(Error::Refused {
                outcome: super::Outcome::Failed,
                context: refusal,
            })
    }
    fn domain() -> String {
        format!("gui/{}", rtk_ipc::current_user_id())
    }
    fn label(service: &UserService) -> String {
        format!("org.ratatoskr.{}", service.name)
    }
    fn target(service: &UserService) -> String {
        format!("{}/{}", domain(), label(service))
    }
    fn definition(service: &UserService) -> Result<PathBuf> {
        let home = std::env::var_os("HOME")
            .ok_or_else(|| Error::absent("a home directory for user services"))?;
        Ok(Path::new(&home)
            .join("Library/LaunchAgents")
            .join(format!("{}.plist", label(service))))
    }
    /// Whether launchd has the agent. It says nothing useful when it does not.
    fn loaded(service: &UserService) -> Result<bool> {
        Ok(std::process::Command::new("/bin/launchctl")
            .args(["print", &target(service)])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?
            .success())
    }

    pub fn registered(service: &UserService) -> Result<bool> {
        Ok(definition(service)?.try_exists()?)
    }
    pub fn available() -> Result<()> {
        match command("/bin/launchctl", &["print", &domain()]) {
            Ok(true) => Ok(()),
            _ => Err(Error::absent(
                "this user has no login session to run a service",
            )),
        }
    }
    /// launchd loads the agents in this directory at login.
    pub fn register(service: &UserService) -> Result<()> {
        let text = super::launchd_agent(
            &label(service),
            &service.executable(),
            &service.state,
            &service.token_file(),
            &service.log(),
        )?;
        write_definition(&definition(service)?, &text)
    }
    pub fn start(service: &UserService) -> Result<()> {
        if loaded(service)? {
            return launchctl(&["kickstart", &target(service)], "starting the service");
        }
        let definition = definition(service)?;
        launchctl(
            &["bootstrap", &domain(), super::text(&definition)?],
            "starting the service",
        )
    }
    pub fn stop(service: &UserService) -> Result<()> {
        if !loaded(service)? {
            return Ok(());
        }
        launchctl(&["bootout", &target(service)], "stopping the service")
    }
    pub fn unregister(service: &UserService) -> Result<()> {
        remove_file(&definition(service)?)
    }
}

#[cfg(windows)]
mod manager {
    use super::{Error, PathBuf, Result, UserService, command};
    use std::os::windows::process::CommandExt;

    pub const SILENT: &str = "the service is registered but does not answer; service\\rtkd.log in the state directory says why";
    const RUN: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    /// CREATE_NO_WINDOW: the daemon and its child processes share a console nobody sees.
    /// CREATE_NEW_PROCESS_GROUP: a Ctrl+C in the terminal that started it is not for it.
    const HIDDEN: u32 = 0x0800_0000 | 0x200;

    fn reg(arguments: &[&str]) -> Result<bool> {
        let root = std::env::var_os("SystemRoot")
            .ok_or_else(|| Error::absent("the Windows system directory"))?;
        Ok(command(
            PathBuf::from(root).join("System32").join("reg.exe"),
            arguments,
        )?)
    }
    pub fn registered(service: &UserService) -> Result<bool> {
        reg(&["query", RUN, "/v", &service.name])
    }

    pub fn available() -> Result<()> {
        Ok(())
    }
    pub fn register(service: &UserService) -> Result<()> {
        let value = super::logon_command(&service.executable(), &service.state)?;
        reg(&[
            "add",
            RUN,
            "/v",
            &service.name,
            "/t",
            "REG_SZ",
            "/d",
            &value,
            "/f",
        ])?
        .then_some(())
        .ok_or_else(|| Error::denied("registering the logon command"))
    }
    pub fn start(service: &UserService) -> Result<()> {
        // Whole again for each start, and for appending, so that it can be emptied in between.
        std::fs::File::create(service.log())?;
        let log = std::fs::OpenOptions::new()
            .append(true)
            .open(service.log())?;
        std::process::Command::new(service.executable())
            .args(["run", "--state-dir"])
            .arg(&service.state)
            .arg("--token-file")
            .arg(service.token_file())
            .arg("--share-token")
            .env(crate::kept_small::LOG_FILE, service.log())
            .creation_flags(HIDDEN)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(log)
            .spawn()?;
        Ok(())
    }
    pub fn unregister(service: &UserService) -> Result<()> {
        if !registered(service)? {
            return Ok(());
        }
        reg(&["delete", RUN, "/v", &service.name, "/f"])?
            .then_some(())
            .ok_or_else(|| Error::denied("removing the logon command"))
    }
}

/// No per-user service manager is supported here (§17.5: FreeBSD is a later tier).
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod manager {
    use super::{Error, Result, UserService};

    pub const SILENT: &str = "user services on this platform";

    pub fn registered(_: &UserService) -> Result<bool> {
        Ok(false)
    }

    pub fn available() -> Result<()> {
        Err(Error::absent(SILENT))
    }
    pub fn register(_: &UserService) -> Result<()> {
        available()
    }
    pub fn start(_: &UserService) -> Result<()> {
        available()
    }
    pub fn stop(_: &UserService) -> Result<()> {
        available()
    }
    pub fn unregister(_: &UserService) -> Result<()> {
        available()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ODD: &str = "/home/a b/50%\"$HOME\"\\x&<y>";

    /// Read back what `systemd.syntax(7)` and `systemd.service(5)` say the quoted words mean.
    #[test]
    fn a_unit_names_exactly_the_paths_it_was_given() {
        let odd = Path::new(ODD);
        let unit = systemd_unit(&odd.join("rtkd"), odd, &odd.join("token")).unwrap();
        let line = unit
            .lines()
            .find_map(|line| line.strip_prefix("ExecStart=:"))
            .unwrap();
        let mut words = vec![String::new()];
        let (mut quoted, mut characters) = (false, line.chars());
        while let Some(character) = characters.next() {
            let word = words.last_mut().unwrap();
            match character {
                '"' => quoted = !quoted,
                '\\' => word.push(characters.next().unwrap()),
                '%' => {
                    assert_eq!(characters.next(), Some('%'), "a specifier in {line}");
                    word.push('%');
                }
                ' ' if !quoted => words.push(String::new()),
                _ => word.push(character),
            }
        }
        assert_eq!(
            words,
            [
                format!("{ODD}/rtkd"),
                "run".into(),
                "--state-dir".into(),
                ODD.into(),
                "--token-file".into(),
                format!("{ODD}/token"),
                "--share-token".into(),
            ]
        );
        assert!(systemd_unit(odd, Path::new("/a\nExecStartPost=/b"), odd).is_err());
    }

    #[test]
    fn an_agent_escapes_markup_in_its_paths() {
        let odd = Path::new(ODD);
        let agent = launchd_agent("label", odd, odd, odd, odd).unwrap();
        assert_eq!(
            agent
                .matches("<string>/home/a b/50%\"$HOME\"\\x&amp;&lt;y&gt;</string>")
                .count(),
            4
        );
    }

    #[test]
    fn a_logon_command_quotes_its_paths_and_keeps_to_the_limit() {
        assert_eq!(
            logon_command(Path::new(r"C:\a b\rtkd.exe"), Path::new(r"C:\a b\")).unwrap(),
            r#""C:\a b\rtkd.exe" start-service --state-dir "C:\a b""#
        );
        assert!(logon_command(Path::new("rtkd.exe"), Path::new(&"x".repeat(260))).is_err());
    }
}
