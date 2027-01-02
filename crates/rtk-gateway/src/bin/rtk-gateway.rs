//! Standalone gateway and its own custodian role, never a local rtkd.
#![forbid(unsafe_code)]
use rtk_gateway::{Error, Result, control, launch, setup};
use rtk_sdk::services::{
    api::{self, OperationId, Request, dto},
    types::{HasOutcome, Outcome},
};
use std::path::Path;

const HELP: &str = "\
rtk-gateway installed-evidence                       public keys and verified service digest (Linux/macOS)
rtk-gateway service STATE evidence                   installed Windows service, elevated administrator
rtk-gateway service STATE provision CONFIG           transfer a fresh Windows enrollment
rtk-gateway service STATE call OPERATION JSON        manage the installed Windows gateway
rtk-gateway service STATE handoff PROPOSAL           consume a bearer credential on stdout
rtk-gateway declare CONFIG OPERATOR INFRASTRUCTURE   record who operates this gateway, and where
rtk-gateway enroll CONFIG TICKET|@FILE               present an enrollment ticket; prints the claim
rtk-gateway install CONFIG APPROVAL|@FILE            install the identity the claim was answered with
rtk-gateway run CONFIG                               serve until stopped
rtk-gateway notices                                  licenses and notices of everything in this program

To the running gateway, on the same machine and as the same user:
rtk-gateway status CONFIG
rtk-gateway join CONFIG SPACE [NOTE]                 ask to join a space; its members see the declaration
rtk-gateway call CONFIG OPERATION JSON               join, request.get, delegate.create, delegate.revoke, space.leave
rtk-gateway stop CONFIG

CONFIG is a JSON file of paths and names. Credentials are private files, never URLs or
configuration values. Nothing is served before the operator's declaration is recorded.";

fn main() {
    #[cfg(windows)]
    rtk_sdk::services::net::install_loopback_connector(|address| {
        Box::pin(rtk_sdk::services::ipc::door::connect(address))
    });
    use rtk_sdk::services::crypto::log::{Program, init};
    let role = if std::env::args_os().nth(1).is_some_and(|s| s == "custodian") {
        Program::Custodian
    } else {
        Program::Gateway
    };
    init(role, None);
    api::register_diagnostics();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(rtk_sdk::services::env::STACK)
        .enable_all()
        .build()
        .expect("gateway runtime");
    rtk_sdk::services::env::on_main_stack(|| runtime.block_on(run()));
    // An inherited Windows control pipe can remain open during shutdown.
    runtime.shutdown_timeout(std::time::Duration::from_secs(2));
    rtk_sdk::services::env::log::exit(true);
}

async fn run() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if let Err(error) = dispatch(&args).await {
        eprintln!(
            "{}",
            serde_json::json!({"outcome":error.outcome(),"reason":error.reason})
        );
        rtk_sdk::services::env::log::note!(
            Error,
            rtk_sdk::services::env::log::Step::Gateway,
            "gateway command failed",
            outcome = error.outcome(),
            development_detail = error.reason.to_string()
        );
        rtk_sdk::services::env::log::exit(false);
        std::process::exit(i32::from(api::outcomes::exit_code(&error.outcome())));
    }
}

async fn dispatch(args: &[std::ffi::OsString]) -> Result<()> {
    // The custodian's directory need not be UTF-8; every other argument is.
    if let [role, state, principal] = args
        && role == "custodian"
    {
        let principal = principal
            .to_str()
            .and_then(|text| text.parse().ok())
            .ok_or(Outcome::Malformed)?;
        return rtk_gateway::run_custodian(state.into(), principal).await;
    }
    let args = args
        .iter()
        .map(|arg| arg.to_str().ok_or(Outcome::Malformed))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    match args.as_slice() {
        ["--help" | "help"] => println!("{HELP}"),
        ["--version"] => println!(
            "{}",
            rtk_sdk::services::env::build_description("rtk-gateway", env!("CARGO_PKG_VERSION"))
        ),
        ["notices"] => println!("{}", rtk_sdk::services::env::notices()),
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        ["installed-evidence"] => println!("{}", launch::installed_evidence().await?),
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        ["installed"] => launch::installed().await?,
        #[cfg(windows)]
        ["installed", state] => rtk_gateway::windows_service::run(Path::new(state)).await?,
        #[cfg(windows)]
        ["service", state, arguments @ ..] => {
            rtk_gateway::windows_service::admin(Path::new(state), arguments).await?
        }
        ["managed", config] => launch::run_managed(Path::new(config)).await?,
        ["run", config] => launch::run(launch::load(Path::new(config))?).await?,
        ["declare", config, operator, infrastructure] => {
            let config = launch::load(Path::new(config))?;
            println!(
                "{}",
                setup::declare(&config, operator, infrastructure).await?
            );
        }
        ["enroll", config, ticket] => {
            let config = launch::load(Path::new(config))?;
            println!("{}", setup::present(&config, &text(ticket)?).await?);
        }
        ["install", config, approval] => {
            let config = launch::load(Path::new(config))?;
            println!("{}", setup::install(&config, &text(approval)?).await?);
        }
        ["status", config] => ask(config, "gateway.status", "{}").await?,
        ["stop", config] => ask(config, "gateway.stop", "{}").await?,
        ["join", config, space] => join(config, space, "").await?,
        ["join", config, space, note] => join(config, space, note).await?,
        ["call", config, operation, input] => ask(config, operation, input).await?,
        [] => {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "operator-and-infrastructure declaration required",
            ));
        }
        _ => {
            return Err(Error::new(
                Outcome::Malformed,
                "unknown command; see rtk-gateway --help",
            ));
        }
    }
    Ok(())
}

/// An argument, or the contents of the file it names after `@`.
fn text(argument: &str) -> Result<zeroize::Zeroizing<String>> {
    Ok(zeroize::Zeroizing::new(match argument.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|_| Error::new(Outcome::NotFound, "the named file"))?,
        None => argument.to_owned(),
    }))
}

async fn join(config: &str, space: &str, note: &str) -> Result<()> {
    let request = dto::JoinRequest {
        space: Some(space.parse().map_err(|_| Error::from(Outcome::Malformed))?),
        link: None,
        note: note.to_owned(),
        accept_disclosure: false,
        introduction: None,
    };
    let input = serde_json::to_string(&request).map_err(|_| Error::from(Outcome::Malformed))?;
    ask(config, "join", &input).await
}

/// Print the running gateway's answer; a refusal also sets the exit status.
async fn ask(config: &str, operation: &str, input: &str) -> Result<()> {
    let config = launch::load(Path::new(config))?;
    let operation: OperationId = operation
        .parse()
        .map_err(|_| Error::new(Outcome::Malformed, "unknown operation"))?;
    let request: Request = operation
        .spec()
        .decode_request(input.as_bytes())
        .map_err(|e| Error::new(e.outcome(), "operation arguments"))?;
    let answer = control::call(&config.state, &request).await?;
    println!("{answer}");
    if answer["reply"]["status"] == "completed" {
        return Ok(());
    }
    let outcome: Outcome = serde_json::from_value(answer["reply"]["outcome"].clone())
        .map_err(|_| Error::from(Outcome::Malformed))?;
    Err(Error::new(outcome, "the gateway refused"))
}
