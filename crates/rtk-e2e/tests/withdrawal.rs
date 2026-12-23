//! PRD §23.4 (T-CN-7, T-CN-8) through the shipped `rtkd` and `rtk`: a bound-use adapter found
//! broken is withdrawn by a release signer's statement, applied with `rtk capability withdraw`;
//! from then on a secret that allowed only that adapter is unusable, refused before anything
//! reaches its custodian, until its creator re-issues it.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
// This test uses only part of the shared secret fixture.
#[allow(dead_code)]
#[path = "support/secret.rs"]
mod secret;
mod support;
use rtk_api::{dto::*, ops};
use rtk_testkit::canary::Canary;
use support::completed;

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_adapter_leaves_a_secret_that_allowed_only_it_unusable() {
    let mut random = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
    let seed = zeroize::Zeroizing::new(data_encoding::HEXLOWER.encode(&random).into_bytes());
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::with_features(
        common::Backend::Sqlite,
        &canary,
        &["adapter-crypto", "adapter-reference"],
    )
    .await;
    let (handle, proposal) = fixture
        .import_value(&seed[..], |metadata| {
            metadata["kind"] = "signing-key".into();
            metadata["policy"]["acknowledgments"] = serde_json::json!([
                "acknowledged: reveal-equivalent",
                "acknowledged: same-host-custody"
            ]);
            metadata["policy"]["contained_uses"] = serde_json::json!([]);
            metadata["policy"]["bound_uses"] = serde_json::json!([{
                "adapter": "jwt",
                "operation": "sign_jwt",
                "parameters": {
                    "iss": {"kind": "enumeration", "values": ["https://issuer.test"]},
                    "aud": {"kind": "enumeration", "values": ["api.test"]},
                    "kid": {"kind": "enumeration", "values": ["k1"]},
                    "sub": {"kind": "text", "max_bytes": 256},
                    "scope": {"kind": "text", "max_bytes": 512},
                    "lifetime_s": {"kind": "integer", "min": 1, "max": 600}
                },
                "charged": false,
                "twin": null,
                "destination": {"kind": "executable", "digest": "05".repeat(32), "arguments": []},
                "rate": {"uses": 10, "per": 60_000}
            }]);
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let body = serde_json::json!({
        "use": "bound:jwt:sign_jwt",
        "parameters": {"iss": "https://issuer.test", "aud": "api.test", "kid": "k1",
                       "sub": "agent-2", "scope": "read", "lifetime_s": 60}
    })
    .to_string();
    let mount = format!("JWT_GATE={handle}@jwt");
    let run = async |fixture: &secret::Fixture| {
        fixture
            .daemon
            .cli(
                &[
                    "run",
                    "--secret",
                    &mount,
                    "--",
                    "/usr/bin/sh",
                    "-c",
                    "curl --silent --data \"$1\" \"$JWT_GATE\"",
                    "tool",
                    &body,
                ],
                None,
            )
            .await
            .1
    };
    let signed = run(&fixture).await;
    let result: RunResult = serde_json::from_value(signed["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("run: {signed}"));
    assert!(
        result.output.contains("\"token\""),
        "the adapter signs before its withdrawal: {signed}"
    );

    let release = fixture.release_signer().await;
    let withdrawal = rtk_proto::Signed::sign(
        rtk_policy::CapabilityWithdrawal {
            capability: rtk_policy::adapter_capability("jwt").unwrap(),
            withdrawn_at: rtk_env::Clock::now(&rtk_env::SystemClock),
            reason: "its destination reflects the key".into(),
        },
        &release,
    )
    .unwrap();
    let arguments = serde_json::json!({
        "statement": Rce::new(&withdrawal).unwrap()
    })
    .to_string();
    let (status, applied) = fixture
        .daemon
        .cli(&["capability", "withdraw", "--args", &arguments], None)
        .await;
    assert!(status.success(), "{applied}");
    assert_eq!(applied["reply"]["result"]["newly_withdrawn"], true);
    let refused = run(&fixture).await;
    assert_eq!(
        refused["reply"]["outcome"], "capability-withdrawn:secret.adapter.jwt",
        "a secret allowing only the withdrawn adapter is unusable: {refused}"
    );
    assert!(
        !refused.to_string().contains("token"),
        "nothing was signed: {refused}"
    );
    fixture.stop().await;
}
