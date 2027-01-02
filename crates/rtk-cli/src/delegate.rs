//! `rtk delegate`: hand a subagent threads and rights of your own (PRD §12.5), and stay with its
//! program until it has ended.
use crate::{Invocation, SurfaceClient, SurfaceError, json_arguments, reported};
use clap::{Args, Subcommand};
use rtk_api::{
    Operation, OperationId,
    dto::{
        DelegateCreateRequest, DelegateListing, DelegateProgram, DelegateRevokeRequest,
        DelegateState, DelegateView, Empty, Reply, Response,
    },
    ops,
};
use rtk_types::{DelegateClass, DurationMs, HasOutcome, PrincipalId, SpaceId, ThreadId};
use std::time::Duration;

#[derive(Subcommand, Debug)]
pub enum DelegateCommand {
    /// Create a delegate. With a program, the daemon starts it isolated from this agent where it
    /// can. Without one, the answer names the credential file to start your subagent with, as
    /// RTK_CREDENTIAL_FILE.
    Create {
        #[command(flatten)]
        scope: ScopeArgs,
        /// The whole request as JSON, in place of the other options.
        #[arg(long, conflicts_with_all = ["space", "thread", "allow", "command"])]
        args: Option<String>,
        /// The program and its arguments, after `--`.
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Run a program as a delegate and wait for it. Where no isolation can be built, it runs as
    /// an ordinary process of yours, and that is reported.
    Run {
        #[command(flatten)]
        scope: ScopeArgs,
        /// The program and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// List your delegates with their class, scope and state.
    List,
    /// End a delegate at once, with its process and what it queued.
    Revoke { principal: PrincipalId },
}

// `create --args` conflicts with the required ones and so stands in for them; `run` has no `--args`.
/// What a delegate may do. All of it has to be your own.
#[derive(Args, Debug)]
pub struct ScopeArgs {
    #[arg(long, required = true)]
    space: Option<SpaceId>,
    /// A thread it may act in. Repeat for more.
    #[arg(long, required = true)]
    thread: Vec<ThreadId>,
    /// A right it gets there, such as read, send or claim. Repeat for more.
    #[arg(long, required = true)]
    allow: Vec<String>,
    /// A secret of that space it may have used, by its handle. It is not given the value, but where
    /// the secret's policy lets a tool hold it (a header, a variable, a file), it can get the value
    /// out. Repeat for more.
    #[arg(long)]
    secret: Vec<rtk_types::SecretHandleId>,
    /// How long it lasts: a number with s, m, h or d, at most 24 hours.
    #[arg(long, default_value = "1h", value_parser = duration)]
    expires: DurationMs,
    /// Ask for a class. The answer states the one it got.
    #[arg(long)]
    class: Option<DelegateClass>,
    /// A directory an isolated program may change, seen as /workspace.
    #[arg(long)]
    workspace: Option<std::path::PathBuf>,
}

pub(crate) fn duration(text: &str) -> Result<DurationMs, String> {
    crate::link::parse_expiry(text).ok_or_else(|| "a number with s, m, h or d".into())
}

impl DelegateCommand {
    pub(crate) fn operation(&self) -> OperationId {
        match self {
            Self::Create { .. } | Self::Run { .. } => OperationId::DelegateCreate,
            Self::List => OperationId::DelegateList,
            Self::Revoke { .. } => OperationId::DelegateRevoke,
        }
    }

    pub(crate) fn invocation(self) -> Result<Invocation, SurfaceError> {
        let operation = self.operation();
        let encoded =
            |value: Result<Vec<u8>, serde_json::Error>| value.map_err(|_| SurfaceError::Malformed);
        match self {
            Self::Create {
                args: Some(args), ..
            } => Ok(Invocation::new(operation, json_arguments(Some(&args))?)),
            Self::Create { scope, command, .. } => Ok(Invocation::new(
                operation,
                encoded(serde_json::to_vec(&scope.request(command)?))?,
            )),
            Self::Run { scope, command } => {
                let mut invocation = Invocation::new(
                    operation,
                    encoded(serde_json::to_vec(&scope.request(command.clone())?))?,
                );
                invocation.delegate_program = Some(command);
                Ok(invocation)
            }
            Self::List => Ok(Invocation::new(operation, b"{}".to_vec())),
            Self::Revoke { principal } => Ok(Invocation::new(
                operation,
                encoded(serde_json::to_vec(&DelegateRevokeRequest {
                    principal,
                    exited: false,
                }))?,
            )),
        }
    }
}

impl ScopeArgs {
    fn request(self, command: Vec<String>) -> Result<DelegateCreateRequest, SurfaceError> {
        let workspace = self
            .workspace
            .map(|path| {
                std::path::absolute(path)
                    .ok()
                    .and_then(|path| path.into_os_string().into_string().ok())
                    .ok_or(SurfaceError::Malformed)
            })
            .transpose()?;
        Ok(DelegateCreateRequest {
            principal: None,
            class: self.class,
            space: self.space.ok_or(SurfaceError::Malformed)?,
            threads: self.thread,
            rights: self
                .allow
                .into_iter()
                .map(|right| {
                    serde_json::from_value(right.into()).map_err(|_| SurfaceError::Malformed)
                })
                .collect::<Result<_, _>>()?,
            secrets: self.secret,
            expiry: rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(self.expires),
            program: (!command.is_empty()).then_some(DelegateProgram { command, workspace }),
            services: Vec::new(),
            assistant: None,
        })
    }
}

/// What ends `rtk delegate run` from outside: Ctrl-C, a supervisor's SIGTERM, a closed terminal.
/// Listening starts before the delegate exists, so none of them leaves one behind.
pub(crate) struct Interrupts {
    #[cfg(unix)]
    signals: [tokio::signal::unix::Signal; 3],
}
impl Interrupts {
    pub(crate) fn listen() -> std::io::Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            signals: {
                use tokio::signal::unix::{SignalKind, signal};
                [
                    signal(SignalKind::interrupt())?,
                    signal(SignalKind::terminate())?,
                    signal(SignalKind::hangup())?,
                ]
            },
        })
    }
    async fn received(&mut self) {
        #[cfg(unix)]
        {
            let [interrupt, terminate, hangup] = &mut self.signals;
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
                _ = hangup.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// Stay with a delegate that was just created until its program has ended. Returns the last
/// answer about it and the program's exit code.
pub(crate) async fn attend(
    client: &SurfaceClient,
    created: DelegateView,
    program: &[String],
    interrupts: &mut Interrupts,
    json: bool,
    timeout: Duration,
) -> (serde_json::Value, i32) {
    eprintln!(
        "delegate {} is {}: {}",
        created.principal, created.class, created.isolation
    );
    if let Some(reason) = &created.isolation_unavailable {
        eprintln!("it is not isolated: {reason}");
    }
    let ended = if created.started {
        follow(client, &created, interrupts, timeout).await
    } else {
        run_here(client, &created, program, interrupts, json, timeout).await
    };
    match ended {
        Ok(view) => {
            let code = view.exit.unwrap_or(if view.state == DelegateState::Exited {
                1
            } else {
                // Ended from outside: by its expiry, a revocation or the daemon.
                130
            });
            let answer = ops::DelegateCreate::response(Reply::Completed { result: view })
                .ok()
                .and_then(|response| serde_json::to_value(response).ok());
            match answer {
                Some(answer) => (answer, code),
                None => failed(SurfaceError::OutcomeUnknown),
            }
        }
        Err(error) => failed(error),
    }
}

fn failed(error: SurfaceError) -> (serde_json::Value, i32) {
    let value = reported(
        OperationId::DelegateCreate,
        error.outcome(),
        Some("delegate"),
    );
    let code = crate::response_exit_code(&value);
    (value, code)
}

/// Wait for a program the daemon runs. Interrupting this command revokes the delegate.
async fn follow(
    client: &SurfaceClient,
    created: &DelegateView,
    interrupts: &mut Interrupts,
    timeout: Duration,
) -> Result<DelegateView, SurfaceError> {
    let ended = async {
        loop {
            let delegates: DelegateListing =
                call::<ops::DelegateList>(client, &Empty {}, timeout).await?;
            let current = delegates
                .delegates
                .into_iter()
                .find(|delegate| delegate.principal == created.principal)
                .ok_or(SurfaceError::OutcomeUnknown)?;
            if current.state != DelegateState::Active {
                return Ok(current);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::select! {
        ended = ended => ended,
        () = interrupts.received() => end(client, created.principal, false, timeout).await,
    }
}

/// Run the program as an ordinary process of this user, with the delegate's credential and
/// without this agent's own.
async fn run_here(
    client: &SurfaceClient,
    created: &DelegateView,
    program: &[String],
    interrupts: &mut Interrupts,
    json: bool,
    timeout: Duration,
) -> Result<DelegateView, SurfaceError> {
    let ran = async {
        let (name, args) = program.split_first().ok_or(SurfaceError::Malformed)?;
        let file = created
            .credential_file
            .as_ref()
            .ok_or(SurfaceError::Authentication)?;
        let mut command = tokio::process::Command::new(name);
        command
            .args(args)
            .env(rtkd_core::delegates::CREDENTIAL_ENV, file)
            .env_remove("RTK_API_TOKEN")
            .env_remove("RTK_API_LOOPBACK")
            .kill_on_drop(true);
        if json {
            // The answer on stdout is this command's own.
            command.stdout(std::process::Stdio::piped());
        }
        let child = command.spawn().map_err(|_| SurfaceError::TargetUnavailable)?;
        tokio::select! {
            output = child.wait_with_output() => output.map(Some).map_err(|_| SurfaceError::OutcomeUnknown),
            () = interrupts.received() => Ok(None),
        }
    }
    .await;
    let finished = matches!(&ran, Ok(Some(_)));
    let mut view = end(client, created.principal, finished, timeout).await?;
    if let Some(output) = ran? {
        view.exit = output.status.code();
        view.output = json.then(|| String::from_utf8_lossy(&output.stdout).into_owned());
    }
    Ok(view)
}

async fn end(
    client: &SurfaceClient,
    principal: PrincipalId,
    exited: bool,
    timeout: Duration,
) -> Result<DelegateView, SurfaceError> {
    call::<ops::DelegateRevoke>(
        client,
        &DelegateRevokeRequest { principal, exited },
        timeout,
    )
    .await
}

async fn call<O: Operation>(
    client: &SurfaceClient,
    request: &O::Request,
    timeout: Duration,
) -> Result<O::Result, SurfaceError> {
    let arguments = serde_json::to_vec(request).map_err(|_| SurfaceError::Malformed)?;
    let body = client.call(O::spec(), &arguments, timeout).await?;
    let response: Response<O::Result> =
        serde_json::from_slice(&body).map_err(|_| SurfaceError::OutcomeUnknown)?;
    match response.reply {
        Reply::Completed { result } => Ok(result),
        _ => Err(SurfaceError::OutcomeUnknown),
    }
}
