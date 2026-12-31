//! PRD §7.11 import at the remote custodian. This command never opens a daemon
//! connection and never takes a socket address from the machine asking for entry.
use super::*;
use rtk_custodian::protocol::{EntryPreview, ValueSource};
use std::io::IsTerminal;

pub(super) async fn run(cli: &Cli, args: &SecretPutArgs, id: RequestId) -> Value {
    let op = OperationId::SecretPut;
    let Some(state) = &cli.state_dir else {
        return reported(
            op,
            Outcome::Malformed,
            Some("give --state-dir for the custodian on this machine"),
        );
    };
    if cli.api_token_stdin {
        return reported(op, Outcome::Malformed, Some("entry uses no daemon token"));
    }
    match submit(state, args, id).await {
        Ok(value) => value,
        Err(LocalRefusal(outcome, reason)) => reported(op, outcome, reason.as_deref()),
    }
}

async fn open_entry(
    state: &Path,
    id: RequestId,
    source: ValueSource,
) -> Result<(rtk_ipc::AuthenticatedStream, EntryPreview), LocalRefusal> {
    let unavailable = || {
        LocalRefusal(
            Outcome::TargetUnavailable,
            Some(
                "run this on the custodian's machine as the account running remote-custodian serve"
                    .into(),
            ),
        )
    };
    let (stream, frame) = tokio::time::timeout(Duration::from_secs(30), async {
        let mut stream =
            rtkd_core::custody::connect_entry(state)
                .await
                .map_err(|error| match error {
                    rtkd_core::Error::Refused {
                        outcome: Outcome::Malformed,
                        ..
                    } => LocalRefusal::from(error),
                    _ => unavailable(),
                })?;
        let request = rtk_codec::to_vec(&(id, source)).map_err(|_| Outcome::Malformed)?;
        stream.send(&request).await.map_err(|_| unavailable())?;
        let frame = stream.recv().await.map_err(|_| unavailable())?;
        Ok::<_, LocalRefusal>((stream, frame))
    })
    .await
    .map_err(|_| Outcome::TimedOut)??;
    if let Ok(IngestAnswer::Refused(outcome)) = rtk_codec::from_slice(&frame) {
        return Err(LocalRefusal(
            outcome,
            Some(
                "check the entry ID. If it expired, was used or the custodian restarted, ask for a new plan".into(),
            ),
        ));
    }
    let preview: EntryPreview = rtk_codec::from_slice(&frame).map_err(|_| Outcome::Malformed)?;
    Ok((stream, preview))
}

async fn submit(state: &Path, args: &SecretPutArgs, id: RequestId) -> Result<Value, LocalRefusal> {
    let source = if args.value_file.is_some() {
        ValueSource::File
    } else if io::stdin().is_terminal() {
        ValueSource::Terminal
    } else {
        ValueSource::Stdin
    };
    // Do not occupy a connection while the person checks the policy and types.
    let (_, preview) = open_entry(state, id, source).await?;
    let proposal = rtk_custodian::ingest::proposal_id(&preview.policy).map_err(|e| e.outcome)?;
    let length = usize::try_from(preview.value_len).map_err(|_| Outcome::Malformed)?;
    if args.preview {
        return Ok(serde_json::json!({"proposal":proposal,"entry":id,"import":preview}));
    }
    if let Some(notice) = preview.bridge_notice() {
        eprintln!("{notice}");
    }
    if source == ValueSource::Terminal {
        let policy = serde_json::to_string_pretty(&preview).map_err(|_| Outcome::Malformed)?;
        eprintln!(
            "{policy}\nCheck proposal {proposal} and its uses. Each connection lasts at most {} minutes. After you type, rtk reconnects and checks the plan again. Enter {length} bytes with echo off, or cancel.",
            rtk_custodian::serve::ENTRY_CONNECTION_MINUTES
        );
    }
    let value =
        read_secret_value_with_capacity(args.value_file.as_deref(), Some(length)).map_err(|e| {
            LocalRefusal(
                e.outcome(),
                Some("read the exact byte count in the plan".into()),
            )
        })?;
    if value.len() != length {
        return Err(LocalRefusal(
            Outcome::Malformed,
            Some("the value length differs from the plan".into()),
        ));
    }
    let (mut stream, current) = open_entry(state, id, source).await?;
    if current != preview {
        return Err(LocalRefusal(
            Outcome::PolicyDenied,
            Some("the entry plan changed. No value was sent".into()),
        ));
    }
    let unknown = || {
        LocalRefusal(
            Outcome::OutcomeUnknown { reason: None },
            Some("the local upload lost its answer. Check activation before trying again".into()),
        )
    };
    let answer = tokio::time::timeout(Duration::from_secs(60), async {
        stream.send(&value).await.map_err(|_| unknown())?;
        drop(value);
        let frame = stream.recv().await.map_err(|_| unknown())?;
        rtk_codec::from_slice(&frame).map_err(|_| unknown())
    })
    .await
    .map_err(|_| unknown())??;
    let op = OperationId::SecretPut;
    let mut reply = Value::Null;
    match answer {
        IngestAnswer::PendingActivation { .. } => {
            apply_ingest_answer(op, &mut reply, answer).map_err(|_| unknown())?;
            if let Some(reason) = reply["reply"]["reason"].as_str() {
                reply["reply"]["reason"] =
                    format!("{reason}\nExpires by {}", preview.expires.rfc3339()).into();
            }
            reply["reply"]["proposal_id"] = serde_json::json!(proposal);
        }
        IngestAnswer::Refused(Outcome::BoundViolated {
            parameter: rtk_types::Param::QL,
        }) => {
            apply_ingest_answer(op, &mut reply, answer).map_err(|_| unknown())?;
        }
        IngestAnswer::Refused(outcome) => {
            return Err(LocalRefusal(
                outcome,
                Some("custodian refused the import. Prepare a new entry to retry".into()),
            ));
        }
        _ => return Err(unknown()),
    }
    Ok(reply)
}
