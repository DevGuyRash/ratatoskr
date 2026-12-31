//! PRD §23.4 (T-CN-7, T-CN-8) through the shipped `rtkd` and `rtk`: a bound-use adapter found
//! broken is withdrawn by a release signer's statement, applied with `rtk capability withdraw`;
//! from then on a secret that allowed only that adapter is unusable, refused before anything
//! reaches its custodian, until its creator re-issues it. A secret that allows another adapter as
//! well keeps that one.
#![cfg(target_os = "linux")]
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

/// A clause that lets a secret sign through `adapter` with `parameters`.
fn bound_use(adapter: &str, operation: &str, parameters: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "adapter": adapter,
        "operation": operation,
        "parameters": parameters,
        "charged": false,
        "twin": null,
        "destination": {"kind": "executable", "digest": "05".repeat(32), "arguments": []},
        "rate": {"uses": 10, "per": 60_000}
    })
}

fn jwt() -> serde_json::Value {
    bound_use(
        "jwt",
        "sign_jwt",
        serde_json::json!({
            "iss": {"kind": "enumeration", "values": ["https://issuer.test"]},
            "aud": {"kind": "enumeration", "values": ["api.test"]},
            "kid": {"kind": "enumeration", "values": ["k1"]},
            "sub": {"kind": "text", "max_bytes": 256},
            "scope": {"kind": "text", "max_bytes": 512},
            "lifetime_s": {"kind": "integer", "min": 1, "max": 600}
        }),
    )
}

fn sshsig() -> serde_json::Value {
    bound_use(
        "sshsig",
        "sign",
        serde_json::json!({
            "content_sha256": {"kind": "text", "max_bytes": 64},
            "namespace": {"kind": "enumeration", "values": ["artifacts@example.test"]}
        }),
    )
}

struct Signer {
    fixture: secret::Fixture,
    handle: rtk_types::SecretHandleId,
}

impl Signer {
    /// A signing key in the daemon's custody that `uses` alone may use.
    async fn new(uses: serde_json::Value) -> Self {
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
                metadata["policy"]["bound_uses"] = uses;
            })
            .await;
        let confirmation = fixture.confirm(&proposal).await;
        completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
        Self { fixture, handle }
    }

    /// Ask the gate of `adapter` for a use, from inside `rtk run`.
    async fn run(&self, adapter: &str, body: serde_json::Value) -> serde_json::Value {
        let mount = format!("SIGN_GATE={}@{adapter}", self.handle);
        let body = body.to_string();
        self.fixture
            .daemon
            .cli(
                &[
                    "run",
                    "--secret",
                    &mount,
                    "--",
                    "/usr/bin/sh",
                    "-c",
                    "curl --silent --data \"$1\" \"$SIGN_GATE\"",
                    "tool",
                    &body,
                ],
                None,
            )
            .await
            .1
    }

    async fn sign_jwt(&self) -> serde_json::Value {
        self.run(
            "jwt",
            serde_json::json!({
                "use": "bound:jwt:sign_jwt",
                "parameters": {"iss": "https://issuer.test", "aud": "api.test", "kid": "k1",
                               "sub": "agent-2", "scope": "read", "lifetime_s": 60}
            }),
        )
        .await
    }

    /// Apply a release signer's withdrawal of `adapter`.
    async fn withdraw(&mut self, adapter: &str) {
        let release = self.fixture.release_signer().await;
        let withdrawal = rtk_proto::Signed::sign(
            rtk_policy::CapabilityWithdrawal {
                capability: rtk_policy::adapter_capability(adapter).unwrap(),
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
        let (status, applied) = self
            .fixture
            .daemon
            .cli(&["capability", "withdraw", "--args", &arguments], None)
            .await;
        assert!(status.success(), "{applied}");
        assert_eq!(applied["reply"]["result"]["newly_withdrawn"], true);
    }
}

fn assert_signed(answer: &serde_json::Value) {
    let result: RunResult = serde_json::from_value(answer["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("run: {answer}"));
    assert!(
        result.output.contains("\"token\""),
        "the adapter signs: {answer}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_adapter_leaves_a_secret_that_allowed_only_it_unusable() {
    let mut signer = Signer::new(serde_json::json!([jwt()])).await;
    assert_signed(&signer.sign_jwt().await);
    signer.withdraw("jwt").await;
    let refused = signer.sign_jwt().await;
    assert_eq!(
        refused["reply"]["outcome"], "capability-withdrawn:secret.adapter.jwt",
        "a secret allowing only the withdrawn adapter is unusable: {refused}"
    );
    assert!(
        !refused.to_string().contains("token"),
        "nothing was signed: {refused}"
    );
    signer.fixture.stop().await;
}

/// PRD §23.4: only the withdrawn adapter's uses end. The same secret still signs through the other
/// adapter its creator allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_adapter_leaves_the_secrets_other_adapter_usable() {
    let mut signer = Signer::new(serde_json::json!([jwt(), sshsig()])).await;
    assert_signed(&signer.sign_jwt().await);
    signer.withdraw("sshsig").await;
    let refused = signer
        .run(
            "sshsig",
            serde_json::json!({
                "use": "bound:sshsig:sign",
                "parameters": {"namespace": "artifacts@example.test",
                               "content_sha256": "00".repeat(32)}
            }),
        )
        .await;
    assert_eq!(
        refused["reply"]["outcome"], "capability-withdrawn:secret.adapter.sshsig",
        "{refused}"
    );
    assert_signed(&signer.sign_jwt().await);
    signer.fixture.stop().await;
}
