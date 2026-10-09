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
    #[cfg(unix)]
    if matches!(cli.command, Command::Custodian) {
        let bootstrap = rtkd_core::supervisor::read_child_bootstrap(ProcessRole::Custodian)?;
        return runtime()?.block_on(rtkd_core::supervisor::run_child(
            bootstrap,
            rtkd_core::custody::run,
        ));
    }
    match cli.command {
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
#[cfg(feature = "broker")]
fn service_error(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "daemon service")
}

#[cfg(unix)]
struct Control {
    peers: Vec<(ProcessRole, rtkd_core::supervisor::RoleHandle)>,
    classes: rtk_api::dto::ClassReport,
    changes: tokio::sync::watch::Sender<u64>,
    config: rtkd_core::config::ConfigStore,
}
#[cfg(unix)]
impl rtkd_core::api::ApiExecutor for Control {
    async fn execute(
        &self,
        _: rtkd_core::api::ApiCaller,
        request: rtk_api::Request,
    ) -> Result<serde_json::Value> {
        use rtkd_core::api::{completed, reported};
        let operation = request.operation();
        match request {
            rtk_api::Request::ConfigGet(_) => completed(operation, self.config.get()?),
            rtk_api::Request::ConfigSet(document) => {
                completed(operation, self.config.replace(document.toml).await?)
            }
            rtk_api::Request::DaemonStatus(_) => {
                let mut running = vec![rtk_api::dto::DaemonRole::Endpoint];
                if self
                    .peers
                    .iter()
                    .any(|(role, handle)| *role == ProcessRole::Custodian && handle.check().is_ok())
                {
                    running.push(rtk_api::dto::DaemonRole::Custodian);
                }
                completed(
                    operation,
                    rtk_api::dto::DaemonStatus {
                        running,
                        classes: self.classes.clone(),
                    },
                )
            }
            rtk_api::Request::Pair(_) => reported(
                operation,
                Outcome::CapabilityAbsent,
                None,
                Some("no-vetting-record:cpace"),
            ),
            _ => {
                for (_, peer) in &self.peers {
                    peer.check()?;
                }
                reported(
                    operation,
                    Outcome::TargetUnavailable,
                    None,
                    Some("endpoint enrollment and broker control service are not configured"),
                )
            }
        }
    }
    fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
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
        let executor = Arc::new(Control {
            config: rtkd_core::config::ConfigStore::open(
                state_dir.join("daemon.toml"),
                config.clone(),
                Arc::new(
                    rtk_crypto::ComputePool::new(
                        std::num::NonZeroUsize::MIN,
                        std::num::NonZeroUsize::new(16).expect("bounded queue"),
                    )
                    .map_err(|error| {
                        Error::refused(error.outcome(), "configuration compute pool")
                    })?,
                ),
            )?,
            peers: vec![(ProcessRole::Custodian, custodian)],
            classes,
            changes,
        });
        let (tokens, _) = rtkd_core::api::bootstrap_token(seed)?;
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
        api.run(async {
            signal_result = shutdown_signal().await;
        })
        .await?;
        signal_result.map_err(Error::from)
    }
    .await;
    let cleanup = supervisor.shutdown().await;
    result.and(cleanup)
}
