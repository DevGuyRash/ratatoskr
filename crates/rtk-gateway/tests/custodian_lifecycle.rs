//! The separate gateway custodian follows its parent process's lifetime (PRD B2, §17.5).
#![cfg(unix)]

use rtk_crypto::{OsRng, rand_core::RngCore};
use rtk_sdk::services::{bootstrap_ipc_token, custodian};
use std::{process::Stdio, time::Duration};
use tokio::io::AsyncWriteExt;
use zeroize::Zeroizing;

#[tokio::test]
async fn custodian_exits_when_its_parent_pipe_closes() {
    let state = tempfile::tempdir().unwrap();
    let principal = rtk_types::PrincipalId::from_bytes([73; 16]);
    let mut seed = Zeroizing::new([0; 64]);
    OsRng.fill_bytes(seed.as_mut());
    let gate_seed = Zeroizing::new(seed[..32].try_into().unwrap());
    let (_, token) = bootstrap_ipc_token(&gate_seed).unwrap();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk-gateway"))
        .arg("custodian")
        .arg(state.path())
        .arg(principal.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(seed.as_slice()).await.unwrap();
    drop(seed);

    let ready = matches!(
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if child.try_wait().unwrap().is_some() {
                    break false;
                }
                if matches!(
                    custodian::serve::gate(
                        &state.path().join("use.sock"),
                        &token,
                        &custodian::protocol::GateCall::Conformance,
                    )
                    .await,
                    Ok(custodian::protocol::GateAnswer::Conformance(_))
                ) {
                    break true;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await,
        Ok(true)
    );
    if !ready {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    assert!(ready, "custodian did not serve with its parent pipe open");

    drop(input);
    let stopped = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    if !matches!(&stopped, Ok(Ok(_))) {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    assert!(
        stopped.is_ok(),
        "custodian did not exit after its parent pipe closed"
    );
    assert!(stopped.unwrap().unwrap().success());
}
