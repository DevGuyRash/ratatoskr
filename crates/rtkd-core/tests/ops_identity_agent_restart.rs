#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;
use rtk_api::{dto::*, ops};
use std::{
    io::Write,
    process::{Command, Stdio},
    time::Duration,
};
use support::{Daemon, completed};

fn token_command(
    daemon: &Daemon,
    action: Option<(&str, rtk_types::PrincipalId)>,
) -> zeroize::Zeroizing<Vec<u8>> {
    let mut command = Command::new(&daemon.binary);
    command
        .args(["token", "--state-dir"])
        .arg(daemon.state.path())
        .arg("--token-stdin")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some((flag, principal)) = action {
        command.arg(flag).arg(principal.to_string());
    }
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&*daemon.authorization_seed)
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "token command failed");
    zeroize::Zeroizing::new(output.stdout)
}
fn credential(bytes: &[u8]) -> (rtk_types::PrincipalId, rtk_ipc::BearerToken) {
    let mut lines = std::str::from_utf8(bytes).unwrap().lines();
    let principal = lines.next().unwrap().parse().unwrap();
    let authorization = rtk_ipc::BearerToken::from_authorization(zeroize::Zeroizing::new(
        lines.next().unwrap().to_owned(),
    ))
    .unwrap();
    assert!(lines.next().is_none());
    (principal, authorization)
}
/// `space` as the restarted daemon shows it without a broker. Creating it told no holds; asked for it,
/// the daemon names the agent itself, whom no log lists yet.
fn shown_offline(mut shown: SpaceView, space: &SpaceView, agent: rtk_types::PrincipalId) {
    let held: Vec<_> = std::mem::take(&mut shown.introductions_held)
        .into_iter()
        .map(|hold| (hold.principal, hold.reason))
        .collect();
    assert_eq!(held, [(agent, IntroductionHoldReason::LogNotRead)]);
    assert_eq!(&shown, space);
}
fn client(daemon: &Daemon, token: &rtk_ipc::BearerToken) -> rtk_api::LocalClient {
    let mut client = rtk_api::LocalClient::new(
        daemon.state.path().join("api/rtkd.sock"),
        nix::unistd::geteuid().as_raw(),
    );
    client.set_token(
        rtk_ipc::BearerToken::from_authorization(zeroize::Zeroizing::new(
            token.as_str().to_owned(),
        ))
        .unwrap(),
    );
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_tokens_preserve_identity_spaces_and_revocation_across_restarts() {
    let mut daemon = Daemon::start().await;
    let (principal, authorization) = credential(&token_command(&daemon, None));
    let agent = client(&daemon, &authorization);
    let request = PrincipalPageRequest {
        principal,
        cursor: None,
        limit: 10,
    };
    let devices = completed(
        agent
            .call::<ops::DeviceList>(&request, Duration::from_secs(20))
            .await
            .unwrap(),
    );
    let device = devices.items[0]
        .certificate
        .decode()
        .unwrap()
        .statement
        .device;
    let space = completed(
        agent
            .call::<ops::SpaceCreate>(&support::solo(), Duration::from_secs(20))
            .await
            .unwrap(),
    );
    assert!(
        rtkd_core::api::mint_local_agent(
            &daemon.state.path().join("api/rtkd.sock"),
            nix::unistd::geteuid().as_raw(),
            &authorization
        )
        .await
        .is_err()
    );
    assert!(
        rtkd_core::api::issue_local_agent(
            &daemon.state.path().join("api/rtkd.sock"),
            nix::unistd::geteuid().as_raw(),
            &authorization,
            principal
        )
        .await
        .is_err()
    );
    // Stray files and old non-identity directories are not enrolled identities (§4.9).
    let agents = daemon.state.path().join("agents");
    std::fs::write(agents.join("README"), "local notes").unwrap();
    std::fs::create_dir(agents.join("old-notes")).unwrap();
    use std::os::unix::ffi::OsStringExt;
    std::fs::write(agents.join(std::ffi::OsString::from_vec(vec![255])), []).unwrap();
    daemon.restart().await;
    assert_eq!(
        completed(
            agent
                .call::<ops::DeviceList>(&request, Duration::from_secs(20))
                .await
                .unwrap()
        )
        .items[0]
            .certificate
            .decode()
            .unwrap()
            .statement
            .device,
        device
    );
    shown_offline(
        completed(
            agent
                .call::<ops::SpaceGet>(
                    &SpaceRequest { space: space.space },
                    Duration::from_secs(20),
                )
                .await
                .unwrap(),
        ),
        &space,
        principal,
    );
    let (reissued, fresh) = credential(&token_command(&daemon, Some(("--principal", principal))));
    assert_eq!(reissued, principal);
    assert!(
        agent
            .call::<ops::DeviceList>(&request, Duration::from_secs(20))
            .await
            .is_err()
    );
    let agent = client(&daemon, &fresh);
    assert_eq!(
        completed(
            agent
                .call::<ops::DeviceList>(&request, Duration::from_secs(20))
                .await
                .unwrap()
        )
        .items[0]
            .certificate
            .decode()
            .unwrap()
            .statement
            .device,
        device
    );
    token_command(&daemon, Some(("--revoke", principal)));
    daemon.restart().await;
    assert!(
        agent
            .call::<ops::DeviceList>(&request, Duration::from_secs(20))
            .await
            .is_err()
    );
    let (same, fresh) = credential(&token_command(&daemon, Some(("--principal", principal))));
    assert_eq!(same, principal);
    shown_offline(
        completed(
            client(&daemon, &fresh)
                .call::<ops::SpaceGet>(
                    &SpaceRequest { space: space.space },
                    Duration::from_secs(20),
                )
                .await
                .unwrap(),
        ),
        &space,
        principal,
    );
}
