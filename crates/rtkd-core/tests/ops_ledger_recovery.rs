//! A rollback reaches both the custodian gate and the person using space recovery (§7.7).
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "../../rtk-secrets/tests/common/mod.rs"]
mod policies;

use rtk_api::{dto::SpaceRequest, ops};
use rtk_crypto::{KeyClass, SeededRng, SigningKey, X25519Secret};
use rtk_custodian::{LedgerEvent, LedgerScope, PolicyBundle, UseLedgerEntry};
use rtk_proto::{IngestOrigin, Payload, SecretEnvelope, SecretPayload, Signed};
use rtk_secrets::budget::SpendStamp;
use rtk_types::{
    CustodianClass, DurationMs, Generation, HasOutcome, Outcome, SecretHandle, SecretKind,
};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(20);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_duplicate_ordinal_revokes_the_key_and_tells_the_creator_to_rotate() {
    let (state, runtime, server, space, info) = api::broker_runtime().await;
    let api = api::Api::start(state.path(), runtime.clone()).await;
    let endpoint = runtime.endpoint();
    let client = runtime.sequencer().await.unwrap();
    let principal = runtime.principal();
    let device = runtime.device();
    let mut rng = SeededRng::from_u64(7541);
    let signer = SigningKey::generate(&mut rng, KeyClass::Device);
    let key = X25519Secret::generate(&mut rng).public_key();
    let certify = async || {
        endpoint
            .certify_custodian(
                key,
                signer.verifying_key(),
                vec![],
                CustodianClass::Sc2,
                [5; 32],
            )
            .await
    };
    certify().await.unwrap();
    endpoint.state_custodian(&client).await.unwrap();
    let authority = endpoint
        .sign_secret_authority([9; 32], Generation(1), space, IngestOrigin::Import, [0; 32])
        .await
        .unwrap();
    let handle = authority.statement.handle().unwrap();
    let mut policy = policies::policy();
    policy.handle = handle;
    policy.creator = principal;
    policy.expires = endpoint.now().saturating_add(DurationMs::from_days(1));
    policy.recipients[0].principal = principal;
    policy.recipients[0].device = Some(device);
    policy.recipients[0].custodian = key.into();
    policy.budget.slices[0].custodian = key.into();
    let payload = SecretPayload {
        handle: SecretHandle::new(
            handle,
            "counted".into(),
            SecretKind::Token,
            vec![],
            Some(100),
            policy.expires,
            vec![],
        ),
        authority: Some(authority),
        envelopes: vec![SecretEnvelope {
            device,
            custodian_key: key,
            envelope: rtk_crypto::hpke_seal(&key, b"custody", b"", b"sealed").unwrap(),
        }],
        policy: PolicyBundle {
            policy: policy.clone(),
            pair: None,
            root: None,
            relays: vec![],
            token: vec![],
            grant: None,
            activation: None,
            grants: vec![],
        }
        .encode()
        .unwrap(),
    };
    let out = endpoint
        .send(rtk_sdk::Compose::new(
            space,
            info.main_thread,
            Payload::Secret(payload),
        ))
        .await
        .unwrap();
    client.wait_accepted(out, WAIT).await.unwrap();
    let first = endpoint.now();
    for seq in 1..=2 {
        let signed = Signed::sign(
            UseLedgerEntry {
                // Historical debits still count without a separate observation.
                receipt: None,
                seq,
                handle,
                event: LedgerEvent::Use,
                readers: [principal].into(),
                scope: Some(LedgerScope {
                    space,
                    principal,
                    generation: Generation(1),
                    grantee: None,
                    grant_digest: None,
                }),
                use_name: policy.uses[0].name.clone(),
                use_class: Some(policy.uses[0].class),
                destination: "bound".into(),
                stamp: Some(SpendStamp::Partitioned {
                    slice: policy.budget.slices[0].id,
                    ordinal: 1,
                }),
                at: first.saturating_add(DurationMs::from_millis(seq)),
                outcome: None,
                reveal_equivalent: false,
                echo_detected: false,
                attempt: None,
                on_behalf_of: None,
            },
            &signer,
        )
        .unwrap();
        let out = rtk_sdk::secret_driver::queue_ledger(endpoint, space, &signed)
            .await
            .unwrap();
        client.wait_accepted(out, WAIT).await.unwrap();
    }
    let view = api::completed(
        api.call::<ops::SpaceRecovery>(&SpaceRequest { space })
            .await,
    )
    .contradiction
    .unwrap();
    assert_eq!(view.evidence, "duplicate-use-ordinal");
    assert_eq!(
        serde_json::to_value(view.fault).unwrap()["party"],
        "custodian"
    );
    assert!(view.guidance.contains("rotate") && view.guidance.contains("at its source"));
    assert_eq!(
        certify().await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    // One with keys of its own takes its place.
    let fresh = SigningKey::generate(&mut rng, KeyClass::Device);
    endpoint
        .certify_custodian(
            X25519Secret::generate(&mut rng).public_key(),
            fresh.verifying_key(),
            vec![],
            CustodianClass::Sc2,
            [5; 32],
        )
        .await
        .unwrap();
    assert_eq!(
        endpoint
            .secret_gate_state(space, "secret:use".into())
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert!(
        matches!(endpoint.fork_response(space).await.unwrap(),rtk_sdk::ForkResponse::CustodianRevoked {creator,handle:affected,custodian} if creator==principal && affected==handle && custodian==key)
    );
    api.close().await;
    runtime.shutdown().await;
    server.shutdown().await;
}
