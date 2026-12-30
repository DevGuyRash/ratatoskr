//! `rtk connect`: join this machine to a server somebody else runs (PRD §4.1, §7.6, §18.1).
//!
//! No daemon is involved: the pins have to be in place before one starts. The person, not this
//! program, decides whether the file is the operator's, by comparing its fingerprint with what the
//! operator said over a channel that did not carry the file.
use crate::command::ConnectArgs;
use rtk_api::OperationId;
use rtk_types::{HasOutcome as _, Outcome};
use serde_json::{Value, json};
use std::path::Path;

/// Run the command. Returns what to print and the exit code.
pub(crate) fn run(args: &ConnectArgs, state: &Path, as_json: bool) -> (String, i32) {
    let refused = |outcome: Outcome, reason: &str| {
        let value = crate::reported(OperationId::Install, outcome, Some(reason));
        (
            crate::render(&value, as_json),
            crate::response_exit_code(&value),
        )
    };
    let connection = match rtkd_core::connection::read(&args.file) {
        Ok(connection) => connection,
        Err(error) => {
            return refused(
                error.outcome(),
                "this is no usable connection file; ask its sender for it again",
            );
        }
    };
    let Ok(fingerprint) = connection.fingerprint() else {
        return refused(Outcome::Failed, "connection fingerprint");
    };
    let watched = connection.kt.witnesses.k;
    let facts = json!({
        "organization": connection.broker.anchor.org,
        "domain": connection.domain(),
        "broker": connection.broker.endpoint,
        "certificate": if connection.broker.ca.is_empty() { "public" } else { "the server's own authority" },
        "required_witnesses": watched,
        "witnesses": connection.kt.witnesses.witnesses.iter()
            .filter(|_| watched > 0)
            .map(|witness| json!({ "name": witness.name, "operator": witness.declared_operator }))
            .collect::<Vec<Value>>(),
        "fingerprint": fingerprint,
    });
    let described = format!(
        "  Organization  {} ({})\n  Broker        {}\n  Certificate   {}\n  Witnesses     {}\n",
        connection.domain().unwrap_or("no domain"),
        connection.broker.anchor.org,
        connection.broker.endpoint,
        facts["certificate"].as_str().unwrap_or_default(),
        if watched == 0 {
            "none: only its operator watches its log, so spaces there are never host-confidential"
                .to_owned()
        } else {
            format!("{watched} independent ones have to agree")
        },
    );
    let Some(typed) = &args.fingerprint else {
        let value = json!({ "installed": false, "connection": facts });
        let text = format!(
            "This file joins a machine to:\n{described}  Fingerprint   {fingerprint}\n\nNothing was changed. Ask the operator for the fingerprint over another channel, such as a call. If it is the same, run:\n  rtk connect {} --fingerprint FINGERPRINT",
            args.file.display()
        );
        return (if as_json { value.to_string() } else { text }, 0);
    };
    match connection.matches(typed) {
        Ok(true) => {}
        _ => {
            return refused(
                Outcome::PolicyDenied,
                "the fingerprint is not this file's. Do not use it: somebody may have replaced it. Ask the operator for the file again",
            );
        }
    }
    if let Err(error) = rtkd_core::connection::install(state, &connection) {
        return refused(
            error.outcome(),
            error.context().unwrap_or("the connection was not stored"),
        );
    }
    let value = json!({ "installed": true, "connection": facts });
    let text = format!(
        "This machine now trusts:\n{described}\nStored in {}. Nobody is enrolled yet, and nothing was sent.\n\nNext: ask the operator for an invitation. For an agent, save it to a file and run\n  rtk --start-daemon enroll --ticket @INVITATION\nFor another computer of the same person, run `rtk computer add` on the first and `rtk computer join` here.\nFor a person's first computer, where no agent runs, ask for one for a person and run\n  rtkd device enroll --state-dir {} --invitation INVITATION\nIf a daemon is running for this directory, restart it first.",
        state.display(),
        state.display()
    );
    (if as_json { value.to_string() } else { text }, 0)
}
