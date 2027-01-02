//! Installed gateway supervisor (§17.5, §25 B2). The independently verified executable
//! owns its identity, MLS state and HTTPS listener. Only its service account has this
//! private socket. The supervisor opens the authenticated service link.
use super::{Answer, Command, Error, Result, Service, ServicePeer, decode, encode};
use rtk_custodian::protocol::{GateAnswer, GateCall, InstalledReply, InstalledUse};
use rtk_env::log::{Step, note};
use rtk_types::{HasOutcome, Outcome};
use std::{process::Stdio, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    task::JoinSet,
};

async fn exchange(peer: &ServicePeer, mut stream: rtk_ipc::LocalStream) -> Result<()> {
    let bytes = tokio::time::timeout(
        Duration::from_secs(10),
        rtk_ipc::read_frame(&mut stream, rtk_ipc::MAX_FRAME_SIZE),
    )
    .await
    .map_err(|_| Error::absent("gateway request timeout"))??;
    let InstalledUse { published, call } = decode(&bytes)?;
    let (info, verified) = peer.inspect().await?;
    let established = verified.filter(|digest| Some(*digest) == published);
    let answer = if matches!(&call, GateCall::Conformance) {
        GateAnswer::Conformance(info.conformance)
    } else if call.needs_class() && established.is_none() {
        GateAnswer::Refused(Outcome::UnsupportedForRecipient)
    } else {
        let command = encode(&Command::Gate(Box::new(call)))?;
        match peer
            .call_with_digest(&command, established)
            .await
            .and_then(|answer| decode::<Answer>(&answer))
        {
            Ok(Answer::Gate(reply)) => *reply,
            Ok(Answer::Refused(outcome)) => GateAnswer::Refused(outcome),
            Ok(_) => return Err(Error::malformed("gateway custodian answer")),
            Err(error) => return Err(error),
        }
    };
    let reply = InstalledReply {
        identity: info.identity,
        verified,
        answer,
    };
    rtk_ipc::write_frame(&mut stream, &encode(&reply)?, rtk_ipc::MAX_FRAME_SIZE).await?;
    Ok(())
}

pub async fn gateway_service(stop: impl Future<Output = ()>) -> Result<()> {
    let service = Service::Gateway;
    #[cfg(target_os = "freebsd")]
    crate::service::require_enclosed()?;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    crate::service::await_custodian(service)?;
    let peer = Arc::new(ServicePeer::open(service)?);
    let installation = peer.installation();
    let program = installation.gateway_program()?;
    let state = service.state();
    #[cfg(windows)]
    rtk_crypto::private_fs::directory(&state)?;
    let listener =
        rtk_ipc::PeerListener::bind(state.join("use.sock"), rtk_ipc::current_user_id()).await?;
    let mut command = tokio::process::Command::new(program);
    command.arg("installed");
    #[cfg(windows)]
    command.arg(&state);
    let mut child = command
        .env_remove("CREDENTIALS_DIRECTORY")
        .env_remove("NOTIFY_SOCKET")
        // Beside this process's own, where an administrator looks for both.
        .envs(rtk_env::log::child_env())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    // Child::wait closes child.stdin before waiting. Keep the parent end here
    // so the released program observes EOF even if its supervisor is killed.
    let _lifetime = child
        .stdin
        .take()
        .ok_or_else(|| Error::absent("gateway lifetime pipe"))?;
    let mut output = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| Error::absent("gateway startup pipe"))?,
    )
    .lines();
    let mut calls = JoinSet::new();
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    let mut probes = JoinSet::new();
    let mut ready = false;
    let mut serving = false;
    tokio::pin!(stop);
    let result = loop {
        tokio::select! {
            _ = &mut stop => break Ok(()),
            status = child.wait() => break match status {
                Ok(status) if status.success() && serving => Ok(()),
                _ => Err(Error::absent("the installed gateway stopped")),
            },
            line = output.next_line(), if !serving => {
                let Some(line) = line? else {
                    break Err(Error::absent("the installed gateway did not start"));
                };
                let answer: serde_json::Value = serde_json::from_str(&line)
                    .map_err(|_| Error::malformed("gateway readiness"))?;
                serving = answer["listening"].is_string();
                if !serving && answer["provisioning"] != true {
                    break Err(Error::malformed("gateway startup"));
                }
                if serving {
                    installation.mark_serving(service)?;
                }
                if !ready {
                    crate::service::notify_ready()?;
                    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
                    {
                        // The installer waits for a live listener. Bind only after the released
                        // child has announced HTTPS readiness or first-time provisioning.
                        let socket = rtk_ipc::PeerListener::bind(
                            state.join("ready.sock"), rtk_ipc::current_user_id(),
                        ).await?;
                        probes.spawn(async move {
                            loop {
                                let _ = socket.accept().await;
                            }
                        });
                    }
                    ready = true;
                }
            }
            incoming = listener.accept(), if calls.len() < 32 => {
                if let Ok((stream, _)) = incoming {
                    let peer = peer.clone();
                    calls.spawn(async move {
                        if let Err(error) = exchange(&peer, stream).await {
                            note!(Warn, Step::Custodian, "installed gateway custody request failed", outcome = error.outcome());
                        }
                    });
                }
            }
            Some(_) = calls.join_next(), if !calls.is_empty() => {}
        }
    };
    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while calls.join_next().await.is_some() {}
    })
    .await;
    result
}
