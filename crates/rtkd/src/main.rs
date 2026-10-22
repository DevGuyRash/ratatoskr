//! The headless daemon's synchronous re-exec boundary and process entry points (§17.5).
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use rtk_types::{HasOutcome, Outcome};
use rtkd_core::{Error, Result, process::ProcessRole};
use std::{io::Read, path::PathBuf, sync::Arc};

#[derive(Parser)]
#[command(name = "rtkd", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Render and explicitly confirm an import, or a reveal, on an independently enrolled device.
    #[cfg(unix)]
    SecretConfirm {
        #[arg(long)]
        state_dir: PathBuf,
        /// Generate this device's reveal key, confirm a reveal made for it and show the value.
        #[arg(long)]
        reveal: bool,
    },
    /// Mint or revoke an agent's private local API credential using the bootstrap seed on stdin.
    #[cfg(unix)]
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
        /// Internal lifetime binding for the daemon's embedded broker child.
        #[cfg(target_os = "linux")]
        #[arg(long, hide = true)]
        parent_pid: Option<u32>,
    },
    Bridge {
        platform: String,
    },
    ExtHost,
    Authority,
    Witness,
    Verifier,
    /// Generate reviewable files, or explicitly install/uninstall as root.
    Install {
        #[arg(long)]
        system: bool,
        #[arg(long, default_value = "/")]
        root: PathBuf,
        #[arg(long)]
        stage: Option<PathBuf>,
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
fn entry() -> Result<()> {
    let cli = Cli::parse();
    #[cfg(target_os = "linux")]
    if let Command::Broker {
        parent_pid: Some(parent),
        ..
    } = &cli.command
    {
        rtkd_core::process::prepare_managed_child(*parent)?;
    }
    #[cfg(unix)]
    if matches!(cli.command, Command::Custodian) {
        let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::Custodian)?;
        return runtime()?.block_on(rtkd_core::supervisor::run_child(
            bootstrap,
            rtkd_core::custody::run,
        ));
    }
    match cli.command {
        #[cfg(unix)]
        Command::SecretConfirm { state_dir, reveal } => runtime()?.block_on(
            rtkd_core::secret_confirmation::confirm_device(&state_dir, reveal),
        ),
        #[cfg(unix)]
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
                let uid = nix::unistd::geteuid().as_raw();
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
            #[cfg(unix)]
            {
                runtime()?.block_on(run(state_dir, config, seed))
            }
            #[cfg(not(unix))]
            {
                let _ = (state_dir, config, seed);
                Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "local IPC construction",
                ))
            }
        }
        Command::Broker {
            config: Some(config),
            restored,
            ..
        } => {
            #[cfg(feature = "broker")]
            {
                runtime()?.block_on(async move {
                    let config = rtk_broker::BrokerConfig::load(&config).map_err(service_error)?;
                    let broker = rtk_broker::launch(&config, restored)
                        .await
                        .map_err(service_error)?;
                    let stopped = shutdown_signal().await;
                    broker.shutdown().await;
                    stopped.map_err(Error::from)
                })
            }
            #[cfg(not(feature = "broker"))]
            {
                let _ = (config, restored);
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
            uninstall,
        } => {
            if !system {
                return Err(Error::refused(
                    Outcome::Malformed,
                    "install requires --system",
                ));
            }
            let install = rtkd_core::service::SystemInstall::generate(
                &rtkd_core::service::SystemInstallRequest {
                    executable: std::env::current_exe()?,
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
        Command::Bridge { platform } => {
            let role = ProcessRole::parse(&["bridge".into(), platform])?;
            let ProcessRole::Bridge(_) = role else {
                unreachable!("parsed bridge")
            };
            Err(Error::refused(
                Outcome::CapabilityAbsent,
                "bridge process surface is not enabled",
            ))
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
        Command::ExtHost | Command::Authority | Command::Witness | Command::Verifier => {
            Err(Error::refused(
                Outcome::TargetUnavailable,
                "role requires authenticated deployment configuration",
            ))
        }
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
#[cfg(any(unix, feature = "broker"))]
fn service_error(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "daemon service")
}

#[cfg(unix)]
struct Control {
    context: Arc<rtkd_core::ops::DispatchContext>,
}
#[cfg(unix)]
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
}
#[cfg(unix)]
async fn run(
    state_dir: PathBuf,
    config: rtkd_core::config::DaemonConfig,
    seed: zeroize::Zeroizing<[u8; 32]>,
) -> Result<()> {
    use rtkd_core::{
        api::LocalApi,
        platform::{ClassContext, HostProbe, Platform},
        supervisor::{RestartPolicy, Supervisor, SupervisorPlan},
    };
    rtk_ipc::ensure_secure_socket_dir(&state_dir)?;
    let state_dir = state_dir.canonicalize()?;
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(std::env::current_exe()?),
        RestartPolicy {
            start_timeout: std::time::Duration::from_secs(30),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        state_dir.clone(),
    )?;
    let result = async {
        let mut custodian = supervisor.role(ProcessRole::Custodian)?;
        custodian.wait_running().await?;
        rtkd_core::custody::CustodianPeer(custodian.clone())
            .describe()
            .await?;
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
            custodian: report.sc.class,
            controller: report.cc.class,
            delegate: report.delegate.class,
            basis: rtk_api::dto::ClassBasis::Declared,
            unavailable: Vec::new(),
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
        let endpoint = rtkd_core::endpoint::EndpointRuntime::open(&state_dir).await?;
        endpoint
            .endpoint()
            .configure_operational_defaults(config.operational().clone())
            .await
            .map_err(service_error)?;
        let custodian_peer = rtkd_core::custody::CustodianPeer(custodian.clone());
        let (tokens, bootstrap) = rtkd_core::api::bootstrap_token(seed)?;
        let context = Arc::new(rtkd_core::ops::DispatchContext {
            endpoint: Some(Arc::new(endpoint)),
            config: config_store,
            classes,
            running: vec![
                rtk_api::dto::DaemonRole::Endpoint,
                rtk_api::dto::DaemonRole::Custodian,
            ],
            peers: vec![(ProcessRole::Custodian, custodian)],
            custodian: Some(custodian_peer),
            state_dir: state_dir.clone(),
            embedded_broker: false,
            gateway: Default::default(),
            join_driver: Default::default(),
            changes,
            tokens: tokens.clone(),
            agents: rtkd_core::api::AgentDirectory::open(bootstrap.id(), &tokens, &state_dir)
                .await?,
            caller: None,
            lifecycle: Default::default(),
        });
        context
            .agents
            .configure_operational_defaults(config.operational())
            .await?;
        context.resume_joins().await;
        let executor = Arc::new(Control {
            context: context.clone(),
        });
        let socket = config
            .socket_directory()
            .map_or_else(|| state_dir.join("api"), PathBuf::from)
            .join("rtkd.sock");
        let api = LocalApi::bind(
            &socket,
            nix::unistd::geteuid().as_raw(),
            tokens,
            executor,
            config.loopback(),
        )
        .await?;
        let mut signal_result = Ok(());
        let operator_runtime = context.endpoint()?.clone();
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
        context.close_joins().await;
        context.gateway.shutdown().await;
        api_result?;
        signal_result.map_err(Error::from)
    }
    .await;
    let cleanup = supervisor.shutdown().await;
    result.and(cleanup)
}
