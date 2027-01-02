//! `rtk-broker`: the standalone broker and sequencer server.
//!
//! ```text
//! rtk-broker [--restore] [--parent-stdin] <config.toml>
//! rtk-broker --continue-journal-log <new-origin> <config.toml>
//! rtk-broker --recover-journals <peer> <config.toml>
//! rtk-broker --import-journals <file> <config.toml>
//! rtk-broker --mirror-status <owner> <config.toml>
//! rtk-broker --export-mirror <owner> <new-file> <config.toml>
//! rtk-broker --export-journal-key <state-dir> <new-file>
//! rtk-broker --move-journals <new-config.toml> <config.toml>
//! rtk-broker --version
//! ```
//!
//! `--restore` marks a start after loading the primary store from a backup (§19): the broker
//! then fails closed over any journal that cannot prove its completeness. `--export-journal-key`
//! writes the key of a single broker's object-store journals to a private file, for the cluster it
//! becomes. `--move-journals` copies both journals of a stopped server into the independent stores
//! that a second configuration names, which the server is started with afterwards.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use rtk_types::HasOutcome;

fn usage() -> ExitCode {
    eprintln!(
        "usage: rtk-broker [--restore] [--parent-stdin] <config.toml>\n       \
         rtk-broker --continue-journal-log <new-origin> <config.toml>\n       \
         rtk-broker --recover-journals <peer> <config.toml>\n       \
         rtk-broker --import-journals <file> <config.toml>\n       \
         rtk-broker --mirror-status <owner> <config.toml>\n       \
         rtk-broker --export-mirror <owner> <new-file> <config.toml>\n       \
         rtk-broker --export-journal-key <state-dir> <new-file>\n       \
         rtk-broker --move-journals <new-config.toml> <config.toml>\n       \
         rtk-broker --version"
    );
    ExitCode::from(2)
}

fn export_journal_key(mut args: impl Iterator<Item = std::ffi::OsString>) -> ExitCode {
    let (Some(state), Some(target), None) = (args.next(), args.next(), args.next()) else {
        return usage();
    };
    match rtk_broker::export_journal_key(state.as_ref(), target.as_ref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rtk-broker: {error}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    rtk_crypto::log::init(rtk_env::log::Program::Broker, None);
    let code = rtk_env::on_main_stack(serve);
    rtk_env::log::exit(code == std::process::ExitCode::SUCCESS);
    code
}

fn serve() -> ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.next_if(|arg| arg == "--export-journal-key").is_some() {
        return export_journal_key(args);
    }
    if args.next_if(|arg| arg == "--version").is_some() {
        if args.next().is_some() {
            return usage();
        }
        println!(
            "{}",
            rtk_env::build_description("rtk-broker", env!("CARGO_PKG_VERSION"))
        );
        return ExitCode::SUCCESS;
    }
    let action = args.next_if(|arg| {
        matches!(
            arg.to_str(),
            Some(
                "--continue-journal-log"
                    | "--recover-journals"
                    | "--import-journals"
                    | "--mirror-status"
                    | "--export-mirror"
                    | "--move-journals"
            )
        )
    });
    let mut restore = false;
    let mut parent_stdin = false;
    let mut path: Option<PathBuf> = None;
    let mut operands = Vec::new();
    if let Some(option) = &action {
        let count = if option == "--export-mirror" { 2 } else { 1 };
        operands.extend(args.by_ref().take(count));
        if operands.len() != count || args.len() != 1 {
            return usage();
        }
    }
    for arg in args {
        if arg == "--restore" {
            restore = true;
        } else if arg == "--parent-stdin" {
            parent_stdin = true;
        } else if path.is_none() {
            path = Some(PathBuf::from(arg));
        } else {
            return usage();
        }
    }
    let Some(path) = path else {
        return usage();
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(rtk_env::STACK)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("rtk-broker: cannot start the runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async move {
        let config = match rtk_broker::BrokerConfig::load(&path) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("rtk-broker: {error}");
                return ExitCode::from(2);
            }
        };
        if let Some(action) = action {
            use rtk_broker::mirror::{self, Source};
            let Some(input) = operands.first() else { return usage() };
            if action=="--continue-journal-log" {
                let Some(origin)=input.to_str() else {return usage()};
                return match mirror::continue_log(&config,origin).await {
                    Ok(())=> {println!("Signed journal succession. Set the new origin and fresh retained heads path before starting."); ExitCode::SUCCESS}
                    Err(e)=>{eprintln!("rtk-broker: {e}");ExitCode::FAILURE}
                };
            }
            if action == "--move-journals" {
                let moved = match rtk_broker::BrokerConfig::load(input.as_ref()) {
                    Ok(new) => rtk_broker::move_journals(&config, &new).await,
                    Err(error) => Err(error),
                };
                return match moved {
                    Ok([authority, evidence]) => {
                        println!("Copied and read back: authority={authority} evidence={evidence}. Start every broker of this database with the new journals from now on, and make a new backup.");
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("rtk-broker: nothing uses the new journals yet: {error} ({})", error.outcome());
                        ExitCode::FAILURE
                    }
                };
            }
            let result = match (action.to_str(), input.to_str(), operands.get(1)) {
                (Some("--recover-journals"), Some(name), None) => mirror::recover(&config, Source::Partner(name)).await.map(Some),
                (Some("--import-journals"), _, None) => mirror::recover(&config, Source::File(input.as_ref())).await.map(Some),
                (Some("--mirror-status"), Some(name), None) => mirror::status(&config, name).map(|report| {println!("{name} {report}");None}),
                (Some("--export-mirror"), Some(name), Some(file)) => mirror::export(&config, name, file.as_ref()).map(|report|{println!("{name} {report}");None}),
                _ => return usage(),
            };
            return match result {
                Ok(None)=>ExitCode::SUCCESS,
                Ok(Some([authority,evidence])) => {
                    println!("Verified through witnessed positions, authority={authority} evidence={evidence}");
                    if let Ok(summary) = std::fs::read_to_string(config.state.dir.join(mirror::RETURN_REPORT)) {println!("{summary}");}
                    println!("Later activity is unknown. Run the ordinary --restore checks before serving.");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("rtk-broker: {error} ({})",error.outcome());
                    ExitCode::FAILURE
                }
            };
        }
        let broker = match rtk_broker::launch(&config, restore).await {
            Ok(broker) => broker,
            Err(error) => {
                eprintln!("rtk-broker: {error} ({})", error.outcome());
                return ExitCode::FAILURE;
            }
        };
        if let Some(why) = &broker.copied {
            eprintln!("rtk-broker: this state is a copy: {why}");
        }
        // One line a supervisor (or a test) can wait for.
        println!(
            "rtk-broker listening on {} mode {:?}",
            broker.local_addr,
            broker.mode()
        );
        for (space, gap) in &broker.report.evidence_gaps {
            println!(
                "evidence-gap space={space} request={} outcome={}",
                gap.request_id, gap.outcome
            );
        }
        for (kind, scope, failure) in &broker.report.failures {
            println!(
                "journal-failure {} scope={scope:?} {failure:?}",
                kind.name()
            );
        }
        for (space, missing) in &broker.report.closed_spaces {
            println!(
                "space-closed space={space} missing={}: {}",
                missing.0,
                rtk_broker::SPACE_CLOSED
            );
        }
        for (kind, scope) in &broker.report.unwitnessed {
            println!("unwitnessed {} scope={scope:?}", kind.name());
        }
        if !broker.report.kt_complete {
            println!("key-transparency incomplete: not served");
        }
        let stopped = tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            result = rtk_broker::parent_closed(), if parent_stdin => result,
            () = broker.stood_down() => {
                eprintln!("rtk-broker: {}", rtk_broker::STOOD_DOWN);
                Err(std::io::Error::other(rtk_broker::STOOD_DOWN))
            }
        };
        broker.shutdown().await;
        if stopped.is_err() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    })
}
