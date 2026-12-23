#![cfg(unix)]
use rtk_crypto::{FileKeyStore, KeyStore, MachineId, MachineKey, Unlock};
use rtk_types::{HasOutcome, Outcome};
use rtkd_core::endpoint::EndpointRuntime;

#[tokio::test]
async fn recovery_handoff_refuses_a_shared_shell_and_an_unverified_separate_channel() {
    let state = tempfile::tempdir().unwrap();
    let runtime = EndpointRuntime::open(state.path()).await.unwrap();
    let id = runtime
        .endpoint()
        .prepare_recovery_handoff()
        .await
        .unwrap()
        .unwrap();
    let proposal = runtime.endpoint().proposal(id).await.unwrap();
    assert!(
        proposal
            .text
            .contains("Losing every device and this code loses this identity")
    );
    drop(runtime);
    let directory = state.path().join("endpoint");
    let machine = MachineId::detect().unwrap();
    let wrapping = MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let keys = FileKeyStore::open(
        &directory.join("keys.rce"),
        Unlock::MachineKey(&wrapping),
        &machine,
    )
    .unwrap();
    let key = keys.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap();
    drop(keys);
    let runtime = EndpointRuntime::open(state.path()).await.unwrap();
    for channel in [
        rtk_proto::CeremonyChannel::SharedShell,
        rtk_proto::CeremonyChannel::SeparateDevice,
    ] {
        let signed = rtk_proto::Signed::sign(
            rtk_proto::CeremonyConfirmation {
                proposal: id,
                class: proposal.proposal.class,
                decision: rtk_proto::CeremonyDecision::Confirm,
                rendered: proposal.digest,
                channel,
                device: runtime.device(),
                confirmed_at: runtime.endpoint().now(),
            },
            &key,
        )
        .unwrap();
        // The signature and digest really are valid; changing only the claimed channel
        // cannot turn this unconfined endpoint into a verified separated device.
        let result = runtime.endpoint().take_recovery_handoff(signed).await;
        let error = match result {
            Ok(_) => panic!("recovery code escaped to the agent host"),
            Err(error) => error,
        };
        assert_eq!(error.outcome(), Outcome::SeparationRequired);
    }
    assert_eq!(
        runtime.endpoint().prepare_recovery_handoff().await.unwrap(),
        Some(id)
    );
}
