//! Standalone gateway and its own custodian role, never a local rtkd.
#![forbid(unsafe_code)]
use rtk_sdk::services::{
    api,
    types::{HasOutcome, Outcome},
};
fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("gateway runtime");
    runtime.block_on(run());
    // An inherited Windows control pipe can remain open during shutdown.
    runtime.shutdown_timeout(std::time::Duration::from_secs(2));
}
async fn run() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = match args.first().and_then(|a| a.to_str()) {
        Some("--help") => {
            println!(
                "rtk-gateway init CONFIG.json\nrtk-gateway run CONFIG.json\nRequires a signed operator-and-infrastructure declaration and SDK enrollment. Credentials are private files, never URLs or configuration values."
            );
            Ok(())
        }
        Some("--version") => {
            println!("rtk-gateway {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("custodian") if args.len() == 3 => match args[2].to_str().and_then(|s| s.parse().ok())
        {
            Some(principal) => rtk_gateway::run_custodian(args[1].clone().into(), principal).await,
            None => Err(Outcome::Malformed.into()),
        },
        Some("managed") if args.len() == 2 => {
            rtk_gateway::launch::run_managed(std::path::Path::new(&args[1])).await
        }
        Some("run" | "init") if args.len() == 2 => {
            match rtk_gateway::launch::load(std::path::Path::new(&args[1])) {
                Ok(config) => {
                    if args[0] == "init" {
                        rtk_gateway::launch::initialize(config)
                            .await
                            .map(|v| println!("{v}"))
                    } else {
                        rtk_gateway::launch::run(config).await
                    }
                }
                Err(e) => Err(e),
            }
        }
        _ => Err(rtk_gateway::Error::new(
            Outcome::PolicyDenied,
            "operator-and-infrastructure declaration required",
        )),
    };
    if let Err(error) = result {
        eprintln!(
            "{}",
            serde_json::json!({"outcome":error.outcome(),"reason":error.reason})
        );
        std::process::exit(i32::from(api::outcomes::exit_code(&error.outcome())));
    }
}
