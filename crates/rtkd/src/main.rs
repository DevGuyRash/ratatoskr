//! The headless daemon's synchronous re-exec boundary and process entry points (§17.5).
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use rtk_types::{HasOutcome, Outcome};
use rtkd_core::{Error, Result, process::ProcessRole};
use std::{io::Read, path::PathBuf, sync::Arc};

#[cfg(all(any(unix, windows), feature = "broker"))]
mod server;

#[derive(Parser)]
#[command(name = "rtkd", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[cfg(any(unix, windows))]
#[derive(Subcommand)]
enum DeviceStep {
    /// Enroll this computer as your first device in an organization whose operator invited you.
    /// Run `rtk connect` for the same state directory first, and only on a computer of your own
    /// where no agent runs.
    Enroll {
        #[arg(long)]
        state_dir: PathBuf,
        /// A file holding the invitation. Whoever has it can use it once, so delete it afterwards.
        #[arg(long)]
        invitation: PathBuf,
    },
}
#[derive(Subcommand)]
enum Command {
    /// A person's own device.
    #[cfg(any(unix, windows))]
    Device {
        #[command(subcommand)]
        step: DeviceStep,
    },
    /// Set up and run a server for an organization: a broker, its transparency log and its
    /// identity authority.
    #[cfg(all(any(unix, windows), feature = "broker"))]
    Server {
        #[command(subcommand)]
        step: server::Step,
    },
    /// Render and explicitly confirm an import, or a reveal, on an independently enrolled device.
    #[cfg(any(unix, windows))]
    SecretConfirm {
        #[arg(long)]
        state_dir: PathBuf,
        /// Generate this device's reveal key, confirm a reveal made for it and show the value.
        #[arg(long)]
        reveal: bool,
    },
    /// Mint or revoke an agent's private local API credential using the bootstrap seed on stdin.
    #[cfg(any(unix, windows))]
    Token {
        #[arg(long)]
        state_dir: PathBuf,
        /// Revoke this agent instead of minting a new identity.
        #[arg(long)]
        revoke: Option<rtk_types::PrincipalId>,
        /// Issue a fresh token for an existing identity, retaining its keys and spaces.
        #[arg(long, conflicts_with = "revoke")]
        principal: Option<rtk_types::PrincipalId>,
        #[arg(long)]
        token_stdin: bool,
    },
    /// Supervise local roles and serve the credential-checked HTTP API.
    Run {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Reopen an existing local sequencer for one CLI-owned session (§17.5).
        #[arg(long)]
        resume_embedded: bool,
        /// Found the installation as a person instead of an agent, on its first start.
        #[arg(long)]
        person: bool,
        /// Let later `rtk` commands of this account use this daemon while it runs.
        #[arg(long)]
        share_token: bool,
        /// Receive the initial client's fresh 32-byte token seed through a private stdin pipe.
        #[arg(long)]
        token_stdin: bool,
    },
    /// Managed custodian role; bootstrap is received on the supervisor's private pipe.
    Custodian,
    /// Run the broker library with an explicit operator/TLS/storage configuration.
    Broker {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        restored: bool,
        /// Announce over mDNS that a sequencer is present on this network and how to reach it.
        #[arg(long)]
        announce_lan: bool,
        /// Internal authenticated enrollment broker role.
        #[arg(long, hide = true, conflicts_with_all = ["config", "restored", "announce_lan"])]
        enrollment_child: bool,
        /// Internal lifetime binding for the daemon's embedded broker child.
        #[cfg(target_os = "linux")]
        #[arg(long, hide = true)]
        parent_pid: Option<u32>,
        /// Only managed brokers receive an otherwise unused lifetime pipe.
        #[cfg(not(target_os = "linux"))]
        #[arg(long, hide = true, requires = "config")]
        parent_stdin: bool,
    },
    /// Run as a bridge for one platform: the daemon assembly enrolled as a service whose device
    /// keys the configured operator holds, serving mirror and relay-sealed attachments (§17.6).
    Bridge {
        platform: String,
        #[arg(long, required_unless_present = "web_session_state")]
        state_dir: Option<PathBuf>,
        /// The operator's provisioning: operator name, served spaces, workspace, conversation and
        /// the credential's custodian handle. It holds no secret value.
        #[arg(long, required_unless_present = "web_session_state")]
        config: Option<PathBuf>,
        /// Receive the initial client's fresh 32-byte token seed through a private stdin pipe.
        #[arg(long)]
        token_stdin: bool,
        /// Serve human web sessions on a private socket beside the local authority API.
        #[arg(long)]
        web_session_state: Option<PathBuf>,
    },
    ExtHost,
    /// Compact burned headers after every current member has signed the same checkpoint.
    #[cfg(any(unix, windows))]
    CompactTombstones {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        space: rtk_types::SpaceId,
        #[arg(long)]
        checkpoints: PathBuf,
    },
    /// Read the signed metadata-only audit stream from operator-owned broker state.
    AuditLog {
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        space: rtk_types::SpaceId,
        #[arg(long, default_value_t = 1)]
        from: u64,
    },
    /// Show acceptance evidence, including the retained attestation after a content burn.
    #[cfg(any(unix, windows))]
    AcceptanceEvidence {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        space: rtk_types::SpaceId,
        #[arg(long)]
        request: rtk_types::RequestId,
    },
    /// Show persisted self-monitoring alerts and operator-statement changes.
    #[cfg(any(unix, windows))]
    TransparencyStatus {
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Refresh the installer-pinned release channel and install a verified native artifact.
    #[cfg(any(unix, windows))]
    ReleaseUpdate {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        channel: PathBuf,
        #[arg(long)]
        install: PathBuf,
    },
    /// Provision an encrypted witness role key and print its public C2SP key.
    #[cfg(any(unix, windows))]
    WitnessKey {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Managed authority role; bootstrap is received on the supervisor's private pipe.
    Authority,
    /// Provision the authority's encrypted role keys and print only their public keys, for the
    /// org to certify offline in its root-signed configuration.
    #[cfg(any(unix, windows))]
    AuthorityKey {
        #[arg(long)]
        state_dir: PathBuf,
        /// The org's DNS namespace, which also names the authority's transparency log.
        #[arg(long)]
        namespace: String,
    },
    Witness {
        /// Run a standalone supervised witness using state_dir/witness/configuration.rce.
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Provision V offline and sign the public independence and availability facts on stdin.
    #[cfg(any(unix, windows))]
    VerifierKey {
        #[arg(long)]
        state_dir: PathBuf,
    },
    Verifier,
    /// Generate reviewable files, or explicitly install/uninstall as root.
    Install {
        #[arg(long)]
        system: bool,
        #[arg(long, default_value = "/")]
        root: PathBuf,
        #[arg(long)]
        stage: Option<PathBuf>,
        /// Absolute path to rtkd on the target Linux system, for staged units.
        #[arg(long, requires = "stage")]
        stage_executable: Option<PathBuf>,
        #[arg(long)]
        uninstall: bool,
    },
}
fn main() {
    // This MUST precede argument libraries, threads and every asynchronous runtime.
    match rtkd_core::sandbox::reexec_entry() {
        Ok(Some(code)) => std::process::exit(code),
        Ok(None) => {}
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(rtk_api::outcomes::exit_code(&error.outcome()) as i32);
        }
    }
    let code = match entry() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{}", error);
            rtk_api::outcomes::exit_code(&error.outcome()) as i32
        }
    };
    std::process::exit(code);
}
/// Logs go to stderr. Nothing secret is ever logged. Unless `RUST_LOG` says otherwise only the
/// logs an extension module declared for export are shown (PRD §16.2d): no other output of the
/// daemon changes.
fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("off,rtk_extension=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}
fn entry() -> Result<()> {
    let cli = Cli::parse();
    init_logging();
    #[cfg(target_os = "linux")]
    if let Command::Broker {
        parent_pid: Some(parent),
        ..
    } = &cli.command
    {
        rtkd_core::process::prepare_managed_child(*parent)?;
    }
    #[cfg(any(unix, windows))]
    if matches!(
        cli.command,
        Command::Broker {
            enrollment_child: true,
            ..
        }
    ) {
        #[cfg(feature = "broker")]
        {
            let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::Broker)?;
            return runtime()?.block_on(rtkd_core::supervisor::run_child(
                bootstrap,
                rtkd_core::roles::enrollment_broker,
            ));
        }
        #[cfg(not(feature = "broker"))]
        return Err(Error::refused(
            Outcome::CapabilityAbsent,
            "broker feature is disabled",
        ));
    }
    #[cfg(any(unix, windows))]
    if matches!(cli.command, Command::Authority) {
        let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::Authority)?;
        return runtime()?.block_on(rtkd_core::supervisor::run_child(
            bootstrap,
            rtkd_core::roles::authority,
        ));
    }
    #[cfg(any(unix, windows))]
    if matches!(cli.command, Command::Custodian) {
        let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::Custodian)?;
        return runtime()?.block_on(rtkd_core::supervisor::run_child(
            bootstrap,
            rtkd_core::custody::run,
        ));
    }
    #[cfg(any(unix, windows))]
    if matches!(cli.command, Command::ExtHost) {
        let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::ExtHost)?;
        return runtime()?.block_on(rtkd_core::supervisor::run_child(
            bootstrap,
            rtkd_core::extension::ext_host,
        ));
    }
    #[cfg(any(unix, windows))]
    if matches!(cli.command, Command::Witness { state_dir: None }) {
        let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::Witness)?;
        return runtime()?.block_on(rtkd_core::supervisor::run_child(
            bootstrap,
            rtkd_core::roles::witness,
        ));
    }
    match cli.command {
        #[cfg(all(any(unix, windows), feature = "broker"))]
        Command::Server { step } => runtime()?.block_on(server::run(step)),
        #[cfg(any(unix, windows))]
        Command::Device {
            step:
                DeviceStep::Enroll {
                    state_dir,
                    invitation,
                },
        } => {
            let invitation = zeroize::Zeroizing::new(std::fs::read_to_string(invitation)?);
            runtime()?.block_on(rtkd_core::first_device::enroll(&state_dir, &invitation))
        }
        #[cfg(any(unix, windows))]
        Command::SecretConfirm { state_dir, reveal } => runtime()?.block_on(
            rtkd_core::secret_confirmation::confirm_device(&state_dir, reveal),
        ),
        #[cfg(any(unix, windows))]
        Command::Witness {
            state_dir: Some(state_dir),
        } => runtime()?.block_on(async {
            use rtkd_core::supervisor::{ChildSpec, RestartPolicy, Supervisor, SupervisorPlan};
            let supervisor = Supervisor::start_in(
                SupervisorPlan {
                    executable: std::env::current_exe()?,
                    children: vec![ChildSpec {
                        role: ProcessRole::Witness,
                        required: true,
                    }],
                },
                RestartPolicy::default(),
                Arc::new(rtk_env::SystemClock),
                state_dir,
            )?;
            let mut role = supervisor.role(ProcessRole::Witness)?;
            let result = async {
                role.wait_running().await?;
                shutdown_signal().await.map_err(Error::from)
            }
            .await;
            let stopped = supervisor.shutdown().await;
            result.and(stopped)
        }),
        #[cfg(any(unix, windows))]
        Command::CompactTombstones {
            state_dir,
            space,
            checkpoints,
        } => runtime()?.block_on(async {
            if std::fs::metadata(&checkpoints)?.len() > rtk_proto::MAX_FRAME_LEN as u64 {
                return Err(Error::refused(Outcome::Malformed, "checkpoint input size"));
            }
            let checkpoints = rtk_codec::from_slice(&std::fs::read(checkpoints)?)
                .map_err(|_| Error::refused(Outcome::Malformed, "covering checkpoints"))?;
            let endpoint = rtkd_core::endpoint::EndpointRuntime::open(&state_dir).await?;
            let count = endpoint
                .endpoint()
                .compact_tombstones(space, checkpoints)
                .await
                .map_err(|e| Error::refused(e.outcome(), "tombstone compaction"));
            endpoint.stop_monitoring().await;
            serde_json::to_writer(std::io::stdout().lock(), &count?)
                .map_err(|_| Error::refused(Outcome::Failed, "compaction output"))
        }),
        Command::AuditLog {
            database,
            space,
            from,
        } => {
            #[cfg(feature = "broker")]
            {
                if !database.is_file() {
                    return Err(Error::refused(Outcome::NotFound, "audit database"));
                }
                let audit = rtk_broker::audit::AuditStore::open(database)
                    .map_err(|e| Error::refused(e.outcome(), "audit database"))?;
                let records = audit
                    .read(rtk_proto::Scope::Space(space), from, 256)
                    .map_err(|e| Error::refused(e.outcome(), "audit stream"))?;
                serde_json::to_writer(std::io::stdout().lock(), &records)
                    .map_err(|_| Error::refused(Outcome::Failed, "audit output"))
            }
            #[cfg(not(feature = "broker"))]
            {
                let _ = (database, space, from);
                Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "broker audit feature",
                ))
            }
        }
        #[cfg(any(unix, windows))]
        Command::AcceptanceEvidence {
            state_dir,
            space,
            request,
        } => runtime()?.block_on(async {
            let endpoint = rtkd_core::endpoint::EndpointRuntime::open(&state_dir).await?;
            let evidence = endpoint
                .endpoint()
                .acceptance_evidence(space, request)
                .await
                .map_err(|e| Error::refused(e.outcome(), "acceptance evidence"))?;
            endpoint.stop_monitoring().await;
            serde_json::to_writer(std::io::stdout().lock(), &evidence)
                .map_err(|_| Error::refused(Outcome::Failed, "acceptance evidence output"))
        }),
        #[cfg(any(unix, windows))]
        Command::TransparencyStatus { state_dir } => runtime()?.block_on(async {
            let endpoint = rtkd_core::endpoint::EndpointRuntime::open(&state_dir).await?;
            let status = endpoint
                .endpoint()
                .transparency_status()
                .await
                .map_err(|e| Error::refused(e.outcome(), "transparency status"))?;
            endpoint.stop_monitoring().await;
            serde_json::to_writer(std::io::stdout().lock(), &status)
                .map_err(|_| Error::refused(Outcome::Failed, "transparency status output"))
        }),
        #[cfg(any(unix, windows))]
        Command::ReleaseUpdate {
            state_dir,
            channel,
            install,
        } => {
            let accepted =
                runtime()?.block_on(rtkd_core::release::refresh(&state_dir, &channel, &install))?;
            serde_json::to_writer(std::io::stdout().lock(), &accepted)
                .map_err(|_| Error::refused(Outcome::Failed, "release acceptance output"))
        }
        #[cfg(any(unix, windows))]
        Command::VerifierKey { state_dir } => {
            let mut bytes = Vec::new();
            std::io::stdin()
                .lock()
                .take(65537)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 65536 {
                return Err(Error::refused(Outcome::Overloaded, "verifier declaration"));
            }
            let input = serde_json::from_slice(&bytes)
                .map_err(|_| Error::refused(Outcome::Malformed, "verifier declaration"))?;
            let declaration =
                runtime()?.block_on(rtkd_core::roles::verifier_declaration(&state_dir, input))?;
            serde_json::to_writer(std::io::stdout().lock(), &declaration)
                .map_err(|_| Error::refused(Outcome::Failed, "verifier declaration output"))
        }
        #[cfg(any(unix, windows))]
        Command::AuthorityKey {
            state_dir,
            namespace,
        } => {
            let keys = runtime()?.block_on(rtkd_core::roles::authority_public_keys(
                &state_dir, &namespace,
            ))?;
            serde_json::to_writer(std::io::stdout().lock(), &keys)
                .map_err(|_| Error::refused(Outcome::Failed, "authority public keys output"))
        }
        #[cfg(any(unix, windows))]
        Command::WitnessKey { state_dir, name } => {
            let key =
                runtime()?.block_on(rtkd_core::roles::witness_public_key(&state_dir, &name))?;
            serde_json::to_writer(std::io::stdout().lock(), &key)
                .map_err(|_| Error::refused(Outcome::Failed, "witness public key output"))
        }
        #[cfg(any(unix, windows))]
        Command::Token {
            state_dir,
            revoke,
            principal,
            token_stdin,
        } => {
            if !token_stdin {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "token administration requires --token-stdin",
                ));
            }
            let mut seed = zeroize::Zeroizing::new([0; 32]);
            std::io::stdin().lock().read_exact(&mut *seed)?;
            let (_, token) = rtkd_core::api::bootstrap_token(seed)?;
            runtime()?.block_on(async {
                let socket = state_dir.join("api/rtkd.sock");
                let uid = rtk_ipc::current_user_id();
                let header = token.authorization_header();
                if let Some(principal) = revoke {
                    rtkd_core::api::revoke_local_agent(&socket, uid, &header, principal).await
                } else {
                    let agent = match principal {
                        Some(principal) => {
                            rtkd_core::api::issue_local_agent(&socket, uid, &header, principal)
                                .await?
                        }
                        None => rtkd_core::api::mint_local_agent(&socket, uid, &header).await?,
                    };
                    use std::io::Write;
                    // Explicit credential handoff on stdout; never tracing, argv or TOML.
                    let mut output = std::io::stdout().lock();
                    writeln!(output, "{}", agent.principal)?;
                    writeln!(output, "{}", agent.authorization.as_str())?;
                    Ok(())
                }
            })
        }
        Command::Run {
            state_dir,
            config,
            resume_embedded,
            person,
            share_token,
            token_stdin,
        } => {
            if !token_stdin {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "run requires a client token through --token-stdin",
                ));
            }
            let mut seed = zeroize::Zeroizing::new([0; 32]);
            std::io::stdin().lock().read_exact(&mut *seed)?;
            let config = match config {
                Some(path) => rtkd_core::config::DaemonConfig::load(path)?,
                None => {
                    let path = state_dir.join("daemon.toml");
                    if path.try_exists()? {
                        rtkd_core::config::DaemonConfig::load(path)?
                    } else {
                        Default::default()
                    }
                }
            };
            #[cfg(any(unix, windows))]
            {
                runtime()?.block_on(run(
                    state_dir,
                    config,
                    seed,
                    resume_embedded,
                    person,
                    share_token,
                    None,
                ))
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = (
                    state_dir,
                    config,
                    seed,
                    resume_embedded,
                    person,
                    share_token,
                );
                Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "local IPC construction",
                ))
            }
        }
        Command::Broker {
            config: Some(config),
            restored,
            announce_lan,
            #[cfg(not(target_os = "linux"))]
            parent_stdin,
            ..
        } => {
            #[cfg(feature = "broker")]
            {
                if announce_lan && !cfg!(feature = "lan") {
                    return Err(Error::refused(
                        Outcome::CapabilityAbsent,
                        "lan feature is disabled",
                    ));
                }
                runtime()?.block_on(async move {
                    let config = rtk_broker::BrokerConfig::load(&config).map_err(service_error)?;
                    let policy = rtkd_core::extension::load_broker_policy(&config.state.dir)?;
                    // A server directory put back from a copy says so until its broker served.
                    let restored =
                        restored || rtkd_core::server::Layout::restored(&config.state.dir)?;
                    let broker = rtk_broker::launch_with_metadata(&config, restored, policy)
                        .await
                        .map_err(|error| {
                            eprintln!("the broker does not start: {error}");
                            service_error(error)
                        })?;
                    if restored {
                        eprintln!("{}", server::restored(&broker.report));
                        if broker.mode() == rtk_broker::ServingMode::Serving {
                            rtkd_core::server::Layout::accept_restore(&config.state.dir)?;
                        }
                    }
                    #[cfg(feature = "lan")]
                    let announced = if announce_lan {
                        match rtkd_core::lan::Announced::start(broker.local_addr.port()) {
                            Ok(announced) => Some(announced),
                            Err(error) => {
                                broker.shutdown().await;
                                return Err(error);
                            }
                        }
                    } else {
                        None
                    };
                    #[cfg(target_os = "linux")]
                    let stopped = shutdown_signal().await;
                    #[cfg(not(target_os = "linux"))]
                    let stopped = tokio::select! {
                        signal = shutdown_signal() => signal,
                        closed = rtk_broker::parent_closed(), if parent_stdin => closed,
                    };
                    #[cfg(feature = "lan")]
                    if let Some(announced) = announced
                        && let Err(error) = announced.withdraw().await
                    {
                        tracing::warn!(outcome = %error.outcome(), "the LAN announcement was not withdrawn");
                    }
                    broker.shutdown().await;
                    stopped.map_err(Error::from)
                })
            }
            #[cfg(not(feature = "broker"))]
            {
                let _ = (config, restored, announce_lan);
                #[cfg(not(target_os = "linux"))]
                let _ = parent_stdin;
                Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "broker feature is disabled",
                ))
            }
        }
        Command::Install {
            system,
            root,
            stage,
            stage_executable,
            uninstall,
        } => {
            if !system {
                return Err(Error::refused(
                    Outcome::Malformed,
                    "install requires --system",
                ));
            }
            if !cfg!(target_os = "linux") && stage.is_none() {
                return Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "system service installation on this platform",
                ));
            }
            let executable = match stage_executable {
                Some(path) => path,
                None if cfg!(windows) => {
                    return Err(Error::refused(
                        Outcome::Malformed,
                        "staging from Windows requires --stage-executable with a Linux path",
                    ));
                }
                None => std::env::current_exe()?,
            };
            let install = rtkd_core::service::SystemInstall::generate(
                &rtkd_core::service::SystemInstallRequest {
                    executable,
                    roles: vec![ProcessRole::Run, ProcessRole::Custodian],
                },
            )?;
            if let Some(stage) = stage {
                if uninstall {
                    return Err(Error::refused(Outcome::Malformed, "stage cannot uninstall"));
                }
                install.write(&stage)?;
                Ok(())
            } else if uninstall {
                install.uninstall(&root)
            } else {
                install.apply(&root)
            }
        }
        Command::Bridge {
            platform,
            state_dir,
            config,
            token_stdin,
            web_session_state,
        } => {
            let ProcessRole::Bridge(platform) = ProcessRole::parse(&["bridge".into(), platform])?
            else {
                unreachable!("parsed bridge")
            };
            #[cfg(all(any(unix, windows), feature = "opaque"))]
            if let Some(state) = web_session_state {
                return runtime()?.block_on(rtkd_core::roles::bridge::serve(
                    &state,
                    platform,
                    shutdown_signal(),
                ));
            }
            #[cfg(not(all(any(unix, windows), feature = "opaque")))]
            let _ = web_session_state;
            #[cfg(all(any(unix, windows), feature = "notify"))]
            {
                let (Some(state_dir), Some(config)) = (state_dir, config) else {
                    return Err(Error::refused(
                        Outcome::Malformed,
                        "bridge --state-dir and --config",
                    ));
                };
                if !token_stdin {
                    return Err(Error::refused(
                        Outcome::PolicyDenied,
                        "bridge requires a client token through --token-stdin",
                    ));
                }
                let role = rtkd_core::bridge_role::Role {
                    platform,
                    config: rtkd_core::bridge_role::BridgeConfig::load(&config)?,
                };
                // A platform this build cannot serve is refused before anything starts.
                role.platform()?;
                let mut seed = zeroize::Zeroizing::new([0; 32]);
                std::io::stdin().lock().read_exact(&mut *seed)?;
                let daemon = state_dir.join("daemon.toml");
                let daemon = if daemon.try_exists()? {
                    rtkd_core::config::DaemonConfig::load(daemon)?
                } else {
                    Default::default()
                };
                runtime()?.block_on(run(
                    state_dir,
                    daemon,
                    seed,
                    false,
                    false,
                    false,
                    Some(role),
                ))
            }
            #[cfg(not(all(any(unix, windows), feature = "notify")))]
            {
                let _ = (platform, state_dir, config, token_stdin);
                Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "bridges are not built into this daemon (PRD §22.8)",
                ))
            }
        }
        Command::Broker { config: None, .. } => Err(Error::refused(
            if cfg!(feature = "broker") {
                Outcome::TargetUnavailable
            } else {
                Outcome::CapabilityAbsent
            },
            if cfg!(feature = "broker") {
                "broker requires operator, TLS and store configuration"
            } else {
                "broker feature is disabled"
            },
        )),
        Command::Custodian => Err(Error::refused(
            Outcome::CapabilityAbsent,
            "custodian IPC construction",
        )),
        Command::ExtHost => Err(Error::refused(
            Outcome::CapabilityAbsent,
            "extension process isolation construction",
        )),
        Command::Authority | Command::Witness { .. } | Command::Verifier => Err(Error::refused(
            Outcome::TargetUnavailable,
            "role requires authenticated deployment configuration",
        )),
    }
}
fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(Error::from)
}
async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result = tokio::signal::ctrl_c() => result, _ = terminate.recv() => Ok(()) }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}
#[cfg(any(unix, windows, feature = "broker"))]
fn service_error(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "daemon service")
}

#[cfg(any(unix, windows))]
struct Control {
    context: Arc<rtkd_core::ops::DispatchContext>,
    /// Why the provisioned identity authority was not started, answered to every authority call.
    authority_refusal: Option<Outcome>,
}
#[cfg(any(unix, windows))]
impl rtkd_core::api::ApiExecutor for Control {
    async fn execute(
        &self,
        caller: rtkd_core::api::ApiCaller,
        request: rtk_api::Request,
    ) -> Result<serde_json::Value> {
        rtkd_core::ops::dispatch_with_caller(
            Some(caller),
            request.operation(),
            request,
            self.context.clone(),
        )
        .await
    }
    fn bridge_state(&self) -> Option<&std::path::Path> {
        Some(&self.context.state_dir)
    }
    async fn authority_call(
        &self,
        caller: rtkd_core::api::ApiCaller,
        frame: zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        // Revocation takes effect before an already authenticated request reaches the role.
        if !self.context.tokens.is_active(caller.token) {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "local API token revoked",
            ));
        }
        if let Some(outcome) = &self.authority_refusal {
            return Err(Error::refused(
                outcome.clone(),
                "identity authority provisioning",
            ));
        }
        let (_, role) = self
            .context
            .peers
            .iter()
            .find(|(role, _)| *role == ProcessRole::Authority)
            .ok_or_else(|| {
                Error::refused(
                    Outcome::TargetUnavailable,
                    "authority role is not configured",
                )
            })?;
        // Only the direct TLS listener can supply a remote peer quota identity.
        if !matches!(frame.first(), Some(0 | 1)) {
            return Err(Error::refused(Outcome::Malformed, "local authority frame"));
        }
        role.call_private(frame).await
    }
    async fn apply_authority_feeds(
        &self,
        caller: rtkd_core::api::ApiCaller,
        feeds: rtkd_core::api::SignedAuthorityFeeds,
    ) -> rtkd_core::Result<()> {
        self.context.apply_authority_feeds(caller, feeds).await
    }
    async fn mint_agent(
        &self,
        caller: rtkd_core::api::ApiCaller,
    ) -> Result<rtkd_core::api::MintedAgent> {
        self.context.mint_agent(caller).await
    }
    async fn consent_step(
        &self,
        caller: rtkd_core::api::ApiCaller,
        step: rtkd_core::consent::Step,
    ) -> Result<serde_json::Value> {
        self.context.consent_step(caller, step).await
    }
    async fn decide_in_shell(
        &self,
        caller: rtkd_core::api::ApiCaller,
        proposal: rtk_types::ProposalId,
        decision: rtkd_core::ceremony::ShellDecision,
    ) -> Result<serde_json::Value> {
        self.context
            .clone()
            .decide_in_shell(caller, proposal, decision)
            .await
    }
    async fn named_agent(
        &self,
        caller: rtkd_core::api::ApiCaller,
        name: String,
        create: bool,
        ticket: Option<zeroize::Zeroizing<String>>,
    ) -> Result<rtkd_core::api::AgentCredential> {
        self.context
            .named_agent(caller, name, create, ticket)
            .await
    }
    async fn revoke_agent(
        &self,
        caller: rtkd_core::api::ApiCaller,
        principal: rtk_types::PrincipalId,
    ) -> Result<()> {
        self.context.revoke_agent(caller, principal).await
    }
    async fn issue_agent(
        &self,
        caller: rtkd_core::api::ApiCaller,
        principal: rtk_types::PrincipalId,
    ) -> Result<rtkd_core::api::MintedAgent> {
        self.context.issue_agent(caller, principal).await
    }
    fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.context.changes.subscribe()
    }
    fn delegates(&self) -> Option<&rtkd_core::delegates::Delegates> {
        Some(&self.context.delegates)
    }
}
#[cfg(any(unix, windows))]
async fn run(
    state_dir: PathBuf,
    config: rtkd_core::config::DaemonConfig,
    seed: zeroize::Zeroizing<[u8; 32]>,
    resume_embedded: bool,
    person: bool,
    share_token: bool,
    #[cfg(feature = "notify")] bridge: Option<rtkd_core::bridge_role::Role>,
    #[cfg(not(feature = "notify"))] bridge: Option<std::convert::Infallible>,
) -> Result<()> {
    use rtkd_core::{
        api::LocalApi,
        platform::{ClassContext, HostProbe, Platform},
        supervisor::{RestartPolicy, Supervisor, SupervisorPlan},
    };
    rtk_ipc::ensure_secure_socket_dir(&state_dir)?;
    let state_dir = state_dir.canonicalize()?;
    // A configured remote custodian (§17.5, SC-1) replaces the custodian child: no local
    // custodian runs, and every gate call goes to its use API.
    let remote = config.remote_custodian().cloned();
    // The authority is supervised where the operator provisioned its root-signed configuration.
    // It serves enrollment and status monitoring and nothing the endpoint needs, so neither a
    // configuration that authorizes nothing nor a role that cannot start stops the daemon:
    // authority calls are refused, with the typed reason where it is known, and the supervisor
    // restarts a failed role with backoff.
    let mut plan = SupervisorPlan::user(std::env::current_exe()?);
    if remote.is_some() {
        plan.children
            .retain(|child| child.role != ProcessRole::Custodian);
    }
    let authority = match rtkd_core::roles::authority_provisioning(&state_dir) {
        Ok(Some(_)) => {
            plan.children.push(rtkd_core::supervisor::ChildSpec {
                role: ProcessRole::Authority,
                required: false,
            });
            Ok(true)
        }
        Ok(None) => Ok(false),
        Err(error) => {
            tracing::error!(outcome = %error.outcome(), "the identity authority is not started");
            Err(error.outcome())
        }
    };
    let enrollment = state_dir
        .join("authority/enrollment-broker.toml")
        .try_exists()
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "cannot inspect optional enrollment broker configuration");
            false
        });
    let enrollment_enabled = enrollment && cfg!(feature = "broker") && authority == Ok(true);
    if enrollment_enabled {
        plan.children.push(rtkd_core::supervisor::ChildSpec {
            role: ProcessRole::Broker,
            required: false,
        });
    } else if enrollment {
        tracing::warn!(outcome = %Outcome::CapabilityAbsent, "enrollment broker requires broker support and a provisioned authority");
    }
    // With a remote custodian and no authority, nothing is supervised.
    let supervisor = if plan.children.is_empty() {
        None
    } else {
        Some(Supervisor::start_in(
            plan,
            RestartPolicy {
                start_timeout: std::time::Duration::from_secs(30),
                ..Default::default()
            },
            Arc::new(rtk_env::SystemClock),
            state_dir.clone(),
        )?)
    };
    let supervised = |role: ProcessRole| match &supervisor {
        Some(supervisor) => supervisor.role(role),
        None => Err(Error::refused(Outcome::Malformed, "unsupervised role")),
    };
    let result = async {
        let mut veiled_unavailable = false;
        let (custodian_peer, mut peers) = match &remote {
            None => {
                let mut custodian = supervised(ProcessRole::Custodian)?;
                custodian.wait_running().await?;
                let peer = rtkd_core::custody::CustodianPeer::Local(custodian.clone());
                // Veiled use is reported unavailable, with the custodian's reason, where this
                // host constructs no T-CELL (§7.11).
                if let Some(reason) = peer.describe().await?.veiled_unavailable() {
                    tracing::warn!(%reason, "veiled use is unavailable");
                    veiled_unavailable = true;
                }
                (peer, vec![(ProcessRole::Custodian, custodian)])
            }
            #[cfg(feature = "remote-custodian")]
            Some(remote) => (
                rtkd_core::custody::CustodianPeer::Remote(Arc::new(
                    rtkd_core::custody::RemoteCustodian::connect(remote).await?,
                )),
                Vec::new(),
            ),
            #[cfg(not(feature = "remote-custodian"))]
            Some(_) => {
                return Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "remote custodian selection is not built",
                ));
            }
        };
        let report = rtkd_core::platform::classify(
            &HostProbe::unsupported(Platform::current()),
            ClassContext {
                install: config.install(),
                ..Default::default()
            },
        );
        let classes = rtk_api::dto::ClassReport {
            construction_id: Some(report.construction_id.to_owned()),
            enforcement: report.x.class,
            // A remote custodian's class is the SC-1 its verified statement earned (§17.5).
            custodian: if remote.is_some() {
                rtk_types::CustodianClass::Sc1
            } else {
                report.sc.class
            },
            controller: report.cc.class,
            delegate: report.delegate.class,
            basis: rtk_api::dto::ClassBasis::Declared,
            s2_guidance: report.s2_guidance.map(str::to_owned),
            unavailable: {
                let s2: &[&str] = if report.require_s2().is_err() {
                    &["secret.s2.bound", "secret.s2.contained"]
                } else {
                    &[]
                };
                let veiled: &[&str] = if veiled_unavailable { &["secret.veiled"] } else { &[] };
                s2.iter()
                    .chain(veiled)
                    .map(|id| id.parse().map_err(|_| Error::refused(Outcome::Malformed, "unavailable capability")))
                    .collect::<Result<_>>()?
            },
        };
        let (changes, _) = tokio::sync::watch::channel(0);
        let config_store = rtkd_core::config::ConfigStore::open(
            state_dir.join("daemon.toml"),
            config.clone(),
            Arc::new(
                rtk_crypto::ComputePool::new(
                    std::num::NonZeroUsize::MIN,
                    std::num::NonZeroUsize::new(16).expect("bounded queue"),
                )
                .map_err(|error| Error::refused(error.outcome(), "configuration compute pool"))?,
            ),
        )?;
        #[cfg(feature = "notify")]
        let enroll = match &bridge {
            Some(role) => role.enroll_as()?,
            None if person => rtkd_core::endpoint::EnrollAs::Person,
            None => rtkd_core::endpoint::EnrollAs::Agent,
        };
        #[cfg(not(feature = "notify"))]
        let enroll = {
            let _ = &bridge;
            match person {
                true => rtkd_core::endpoint::EnrollAs::Person,
                false => rtkd_core::endpoint::EnrollAs::Agent,
            }
        };
        let endpoint = rtkd_core::endpoint::EndpointRuntime::open_as(&state_dir, &enroll).await?;
        endpoint
            .endpoint()
            .configure_operational_defaults(config.operational().clone())
            .await
            .map_err(service_error)?;
        rtkd_core::consent::apply(&endpoint, &endpoint, config.consent()).await?;
        // As its org's identity authority, the daemon verifies a human's passkey assertions for
        // its configured WebAuthn relying party (§4.2); without one it enrolls no human.
        if let Some(relying_party) = config.webauthn()? {
            rtkd_core::identity::install_webauthn(endpoint.endpoint(), relying_party)?;
        }
        let running = if remote.is_some() {
            vec![rtk_api::dto::DaemonRole::Endpoint]
        } else {
            vec![
                rtk_api::dto::DaemonRole::Endpoint,
                rtk_api::dto::DaemonRole::Custodian,
            ]
        };
        if authority == Ok(true) {
            // Its readiness is not awaited: the endpoint binds its API whether or not it starts.
            peers.push((
                ProcessRole::Authority,
                supervised(ProcessRole::Authority)?,
            ));
        }
        if enrollment_enabled {
            peers.push((ProcessRole::Broker, supervised(ProcessRole::Broker)?));
        }
        // Every start reopens an installation's local broker: the links it serves live until
        // their own expiry (PRD §13.4), not until the daemon stops. Only up can bootstrap one;
        // resuming never recreates a missing store.
        let resumed = if config.broker_endpoint().is_none() {
            endpoint.resume_embedded_broker().await.unwrap_or_else(|error| {
                tracing::warn!(outcome = %error.outcome(), "local broker unavailable, endpoint remains offline");
                false
            })
        } else {
            false
        };
        // A machine that joined somebody else's broker attaches at every start. One that waits
        // for its identity attaches once it has one, and one that cannot reach the broker now
        // keeps trying below.
        let attached = match config.broker_endpoint() {
            Some(broker) if endpoint.endpoint().identity().await.is_ok() => {
                match endpoint.start_remote_broker(broker).await {
                    Ok(()) => true,
                    Err(error) => {
                        tracing::warn!(outcome = %error.outcome(), "remote broker unavailable, endpoint remains offline");
                        false
                    }
                }
            }
            _ => false,
        };
        // Only a one-command session must see its broker accept a send before it ends.
        let embedded_broker = (resumed || attached) && resume_embedded;
        let (tokens, bootstrap) = rtkd_core::api::bootstrap_token(seed)?;
        let endpoint = Arc::new(endpoint);
        let context = Arc::new(rtkd_core::ops::DispatchContext {
            endpoint: Some(endpoint.clone()),
            config: config_store,
            classes,
            running,
            peers,
            custodian: Some(custodian_peer.clone()),
            state_dir: state_dir.clone(),
            embedded_broker,
            gateway: Default::default(),
            delegates: Default::default(),
            join_driver: Default::default(),
            changes,
            tokens: tokens.clone(),
            agents: rtkd_core::api::AgentDirectory::open(
                bootstrap.id(),
                &tokens,
                &state_dir,
                endpoint,
            )
            .await?,
            caller: None,
            lifecycle: Default::default(),
        });
        context
            .agents
            .configure_operational_defaults(config.operational())
            .await?;
        context.delegates.open(&context).await?;
        context.agents.apply_consent(config.consent()).await?;
        context.agents.attach().await;
        context.resume_joins().await;
        context.resume_calls().await;
        // A bridge process serves its platform's attachments through its custodian, and nothing
        // else: a bridge is no recipient of notices, attaches no bridges and has no note-to-self
        // space (PRD §6.11, §17.6). Every other daemon delivers its own notify registrations and
        // runs the attaching principal's side of its bridges.
        #[cfg(feature = "notify")]
        let (notify, bridges, webhooks, bridge_service) = match bridge {
            Some(role) => (
                None,
                None,
                None,
                Some(rtkd_core::bridge_role::BridgeServiceWorker::start(
                    context.clone(),
                    custodian_peer,
                    role,
                )?),
            ),
            None => (
                Some(rtkd_core::notify_worker::NotifyWorker::start(
                    context.clone(),
                    custodian_peer.clone(),
                )),
                Some(rtkd_core::bridge_worker::BridgeWorker::start(context.clone())),
                Some(rtkd_core::webhooks::WebhookWorker::start(
                    context.clone(),
                    custodian_peer,
                )),
                None,
            ),
        };
        #[cfg(not(feature = "notify"))]
        drop(custodian_peer);
        let reattach = config
            .broker_endpoint()
            .filter(|_| !attached)
            .map(str::to_owned)
            .zip(context.endpoint.clone())
            .map(|(broker, runtime)| {
                let stop = context.lifecycle.shutdown.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            () = stop.cancelled() => return,
                            () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                        }
                        if runtime.endpoint().identity().await.is_ok()
                            && runtime.start_remote_broker(&broker).await.is_ok()
                        {
                            return;
                        }
                    }
                })
            });
        // Keep the principal's identity journal current and publish its state in KT.
        let maintenance = context.endpoint.clone().map(|runtime| {
            tokio::spawn(rtkd_core::identity::run_maintenance(
                runtime,
                context.agents.clone(),
                config.consent().clone(),
                context.lifecycle.shutdown.clone(),
            ))
        });
        let enrollment = context
            .endpoint
            .clone()
            .filter(|_| config.broker_endpoint().is_some())
            .map(|runtime| {
                tokio::spawn(rtkd_core::identity::serve_enrollment(
                    runtime,
                    context.lifecycle.shutdown.clone(),
                ))
            });
        let executor = Arc::new(Control {
            context: context.clone(),
            authority_refusal: authority.err(),
        });
        let socket = config
            .socket_directory()
            .map_or_else(|| state_dir.join("api"), PathBuf::from)
            .join("rtkd.sock");
        // Published before the socket exists: whoever reaches the socket finds the token.
        rtkd_core::api::SharedToken::clear(&state_dir)?;
        let _shared = share_token
            .then(|| rtkd_core::api::SharedToken::publish(&state_dir, &bootstrap))
            .transpose()?;
        let api = LocalApi::bind(
            &socket,
            rtk_ipc::current_user_id(),
            tokens,
            executor,
            config.loopback(),
        )
        .await?;
        let admission = tokio::spawn(context.clone().run_admission());
        let readmission = tokio::spawn(context.clone().run_readmission());
        let introductions = tokio::spawn(context.clone().run_introductions());
        let archives = tokio::spawn(context.clone().run_archives());
        let reminders = tokio::spawn(context.clone().run_reminders());
        let mut signal_result = Ok(());
        let operator_runtime = context.endpoint()?;
        let retention_endpoint = operator_runtime.endpoint().clone();
        let api_result = api
            .run(async {
                let signal = shutdown_signal();
                tokio::pin!(signal);
                loop {
                    // Register the OS signal before admitting work, and stop admission when
                    // shutdown is already requested. An admitted durable pass still finishes.
                    tokio::select! {
                        biased;
                        result = &mut signal => { signal_result = result; break; },
                        _ = context.lifecycle.shutdown.cancelled() => break,
                        _ = std::future::ready(()) => {},
                    }
                    // Once admitted, the durable rewrap/removal pass finishes before shutdown
                    // releases its endpoint, key store or compute pool (PRD §7.10, §25 C1).
                    if let Err(error) = retention_endpoint.maintain_disclosure_details().await {
                        tracing::error!(outcome = %error.outcome(), "disclosure retirement overdue; retrying at next tick");
                    }
                    if let Err(error) = context.agents.maintain_disclosure_details().await {
                        tracing::error!(outcome = %error.outcome(), "managed disclosure retirement overdue; retrying at next tick");
                    }
                    let day = rtk_types::DurationMs::from_days(1).as_millis();
                    let now = retention_endpoint.now().as_millis();
                    let delay = (day - now % day).min(60_000);
                    let deadline = tokio::time::Instant::now()
                        + std::time::Duration::from_millis(delay);
                    // Monitor without requiring an inventory read. Failed reads retain the
                    // last authenticated statement; they never improve a label (PRD §3.8).
                    let monitor = async {
                        if let Err(error) = operator_runtime.refresh_broker_operator_labels().await {
                            tracing::warn!(outcome = %error.outcome(), "operator statement refresh failed");
                        }
                        context.agents.refresh_operator_labels().await;
                    };
                    let stopped = async {
                        tokio::select! {
                            biased;
                            result = &mut signal => result,
                            _ = context.lifecycle.shutdown.cancelled() => Ok(()),
                        }
                    };
                    if let Some(result) = rtkd_core::wait_for_label_maintenance_tick(
                        monitor, deadline, stopped,
                    ).await {
                        signal_result = result;
                        break;
                    }
                }
            })
            .await;
        #[cfg(feature = "notify")]
        {
            if let Some(notify) = notify {
                notify.shutdown().await;
            }
            if let Some(webhooks) = webhooks {
                webhooks.shutdown().await;
            }
            if let Some(bridges) = bridges {
                bridges.shutdown().await;
            }
            if let Some(service) = bridge_service {
                service.shutdown().await;
            }
        }
        context.delegates.shutdown().await;
        context.close_joins().await;
        context.lifecycle.shutdown.cancel();
        let _ = admission.await;
        let _ = readmission.await;
        let _ = introductions.await;
        let _ = archives.await;
        let _ = reminders.await;
        if let Some(maintenance) = maintenance {
            let _ = maintenance.await;
        }
        for task in [reattach, enrollment].into_iter().flatten() {
            let _ = task.await;
        }
        context.gateway.shutdown().await;
        operator_runtime.stop_monitoring().await;
        context.agents.stop_monitoring().await;
        api_result?;
        signal_result.map_err(Error::from)
    }
    .await;
    let cleanup = match supervisor {
        Some(supervisor) => supervisor.shutdown().await,
        None => Ok(()),
    };
    result.and(cleanup)
}
