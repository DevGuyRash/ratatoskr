//! Device file unlock through the shipped daemon (§4.4, §4.11).
#![cfg(target_os = "linux")]
mod support;

use rtk_crypto::{FileKeyStore, KeyStore, MachineId, Passphrase, Unlock};
use std::{io::Write, process::Command, time::Duration};
use support::{Process, WAIT};

#[tokio::test]
async fn device_unlock_requires_the_external_passphrase_across_restarts() {
    let executable = support::binary("rtkd", "rtkd").await;
    let state = rtk_testkit::private_tempdir().unwrap();
    let directory = state.path();
    let external = tempfile::tempdir().unwrap();
    let right = external.path().join("right");
    let wrong = external.path().join("wrong");
    let phrase = Passphrase::generate(&mut rtk_crypto::OsRng, 96).unwrap();
    support::private(&right, phrase.expose_secret().as_bytes());
    support::private(&wrong, b"different\n");
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
    let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
    let mut client = rtk_api::LocalClient::new(
        directory.join("api/rtkd.sock"),
        nix::unistd::geteuid().as_raw(),
    );
    client.set_token(token.authorization_header());
    let mut device = None;
    for credential in [Some(&right), None, Some(&wrong), Some(&right)] {
        let mut command = Command::new(&executable);
        command
            .env_clear()
            .args(["run", "--state-dir"])
            .arg(directory)
            .arg("--token-stdin");
        if let Some(path) = credential {
            command.env("RTK_DEVICE_PASSPHRASE_FILE", path);
        }
        let mut daemon = Process::spawn(command, &directory.join("captures"), "unlock");
        daemon
            .child
            .stdin
            .take()
            .unwrap()
            .write_all(&*seed)
            .unwrap();
        if credential == Some(&right) {
            tokio::time::timeout(WAIT, async {
                loop {
                    assert!(daemon.child.try_wait().unwrap().is_none());
                    if let Ok(reply) = client
                        .call::<rtk_api::ops::DaemonStatus>(
                            &rtk_api::dto::Empty {},
                            Duration::from_secs(2),
                        )
                        .await
                    {
                        support::completed(reply);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap();
            daemon.signal(nix::sys::signal::Signal::SIGTERM);
            daemon.wait().await;
        } else {
            assert!(!daemon.wait().await.success());
        }
        assert!(!directory.join("endpoint/machine.key").exists());
        let keys = FileKeyStore::open(
            &directory.join("endpoint/keys.rce"),
            Unlock::Passphrase(&phrase),
            &MachineId::detect().unwrap(),
        )
        .unwrap();
        let current = keys
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap()
            .verifying_key();
        assert_eq!(*device.get_or_insert(current), current);
    }
}

#[tokio::test]
async fn a_configured_counter_cannot_fall_back_to_a_local_key() {
    let executable = support::binary("rtkd", "rtkd").await;
    let state = rtk_testkit::private_tempdir().unwrap();
    let directory = state.path();
    let endpoint = directory.join("endpoint");
    rtk_ipc::ensure_secure_socket_dir(&endpoint).unwrap();
    support::private(&endpoint.join("tpm-counter"), b"invalid\n");
    let mut command = Command::new(executable);
    command
        .env_clear()
        .args(["run", "--state-dir"])
        .arg(directory)
        .arg("--token-stdin");
    let mut daemon = Process::spawn(command, &directory.join("captures"), "counter");
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
    daemon
        .child
        .stdin
        .take()
        .unwrap()
        .write_all(&*seed)
        .unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            assert!(!endpoint.join("machine.key").exists());
            if let Some(status) = daemon.child.try_wait().unwrap() {
                assert!(!status.success());
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert!(!endpoint.join("keys.rce").exists());
}
