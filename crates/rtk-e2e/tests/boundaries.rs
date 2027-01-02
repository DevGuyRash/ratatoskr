//! Real shipped process boundaries and executable prerequisites for CANON-21.3-NOLEAK.
#![cfg(unix)]
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
#[path = "support/broker_rows.rs"]
mod broker_rows;
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
#[path = "support/custody_scale.rs"]
mod custody_scale;
#[cfg(target_os = "linux")]
#[path = "support/release.rs"]
mod release;
#[cfg(target_os = "linux")]
#[path = "support/secret.rs"]
mod secret;
#[cfg(target_os = "linux")]
#[path = "support/ssh_host.rs"]
mod ssh_host;
mod support;
use rtk_api::{dto::*, ops};
use rtk_testkit::canary::{Canary, CanaryScanner};
use std::{os::unix::fs::FileTypeExt, path::Path, process::Command};
use support::{Daemon, Process, completed};

fn scan_files(scanner: &CanaryScanner, path: &Path, count: &mut usize) {
    for entry in std::fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
        if kind.is_dir() {
            scan_files(scanner, &path, count);
        } else if kind.is_file() {
            *count += 1;
            assert!(
                scanner.scan_file(&path).unwrap().is_empty(),
                "canary reached stored sink {}",
                path.display()
            );
        } else {
            assert!(
                kind.is_socket(),
                "unexpected unscanned filesystem object {}",
                path.display()
            );
        }
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_ingest_keeps_the_value_out_of_storage_while_waiting_for_activation() {
    let mut daemon = Daemon::start().await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let canary = Canary::generate(&mut rand_core::OsRng);
    let fixtures: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut metadata = fixtures["secret.put"]["metadata"].clone();
    metadata["space"] = serde_json::json!(up.solo.space);
    metadata["display_name"] = "e2e contained credential".into();
    metadata["origin"] = "import".into();
    metadata["value_len"] = canary.value().len().into();
    metadata["declared_entropy_bits"] = 256.into();
    // PRD §7.11: an actual permitted use, bounded rate and explicit pass-through acknowledgment.
    metadata["policy"]["contained_uses"] = serde_json::json!([{
        "form": {"kind": "http-header", "name": "authorization"},
        "destination": {"kind": "origin", "origin": "https://example.org", "method": "GET", "path_prefix": "/resource"},
        "rate": {"uses": 1, "per": 60_000}
    }]);
    metadata["policy"]["acknowledgments"] = serde_json::json!(["acknowledged: reveal-equivalent"]);
    metadata["policy"]["require_charged"] = false.into();
    metadata["recipients"] = serde_json::json!([up.principal]);
    metadata["policy"]["budget"]["slices"][0]["recipient"] = serde_json::json!(up.principal);
    metadata["policy"]["expiry"] = serde_json::json!(
        rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(rtk_types::DurationMs::from_mins(20))
    );
    let text = serde_json::to_string(&metadata).unwrap();
    let (status, response) = daemon
        .cli(
            &["secret", "put", "--metadata", &text],
            Some(canary.value()),
        )
        .await;
    // Upload cannot silently complete the independent activation ceremony.
    let scanner = CanaryScanner::new([canary]).unwrap();
    drop(daemon.process.take());
    let mut scanned = 0;
    scan_files(&scanner, daemon.state.path(), &mut scanned);
    assert!(
        scanned > 5,
        "scan process captures, endpoint/custodian databases, WAL and keys"
    );
    assert!(!status.success());
    assert_eq!(response["reply"]["outcome"], "imported, pending-activation");
    assert!(response["reply"]["proposal_id"].is_string());
    // §7.11 "import": nothing confines this caller, so the person reads who else could see the value
    // and the ways that avoid it.
    let warned = response["reply"]["reason"].as_str().unwrap();
    for said in [
        "agent running unconfined as the same OS user",
        "generate",
        "exchange",
        "import from another device",
        "whatever process produced standard input",
    ] {
        assert!(
            warned.contains(said),
            "the exposure list says {said:?}: {warned}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unconfined_agent_cannot_use_an_s2_secret() {
    let daemon = Daemon::start().await;
    let handle = rtk_types::SecretHandleId::from_bytes([49; 16]);
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let response = daemon
        .call::<ops::SecretUse>(&SecretUseRequest {
            space: up.solo.space,
            request: rtk_types::RequestId::from_bytes([50; 16]),
            handle,
            use_name: "contained-0".into(),
            args: serde_json::json!({}),
            deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(rtk_types::DurationMs::from_mins(1)),
        })
        .await;
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::UnsupportedForRecipient,
            ..
        }
    ));
}

#[cfg(target_os = "linux")]
async fn run_secret(backend: common::Backend) {
    use rtk_types::*;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let fixture = secret::Fixture::new(backend, &canary).await;
    let endpoint_pid = fixture.daemon.process.as_ref().unwrap().child.id();
    secret::scan_endpoint(&scanner, endpoint_pid);
    let ceremony = fixture
        .daemon
        .evidence_case("ceremony", &["secret.s2.contained"])
        .await;
    let origin = fixture.api.origin();
    let address = origin.strip_prefix("https://").unwrap();
    let display = "pinned e2e credential";
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            assert_eq!(metadata["display_name"], display);
            assert_eq!(
                metadata["policy"]["contained_uses"][0]["destination"]["origin"],
                origin
            );
        })
        .await;
    secret::scan_endpoint(&scanner, endpoint_pid);
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let (status, response) = fixture
        .daemon
        .cli(&["run", "--secret", &mount, "--", "/usr/bin/true"], None)
        .await;
    assert!(!status.success());
    assert_eq!(
        response["reply"]["outcome"],
        "ceremony-required",
        "pending run: {response}; daemon diagnostics: {}",
        String::from_utf8_lossy(&fixture.daemon.process.as_ref().unwrap().stderr())
    );
    assert_eq!(fixture.api.authorized(), 0);
    let confirmation = fixture.confirm(&proposal).await;
    let mut forged = confirmation.clone();
    let mut grant = forged.secret_grants[0].decode().unwrap();
    grant.statement.recipient = PrincipalId::from_bytes([71; 16]);
    forged.secret_grants[0] = Rce::new(&grant).unwrap();
    let refusal = fixture.daemon.call::<ops::Confirm>(&forged).await;
    assert!(matches!(
        refusal.reply,
        Reply::Reported {
            outcome: Outcome::SignatureInvalid,
            ..
        }
    ));
    ceremony_guards(&fixture, &proposal).await;
    // Two confirmations at once: the secret's own lock lets exactly one activate it, and the
    // other finds the activation completed.
    let (first, second) = tokio::join!(
        fixture.daemon.call::<ops::Confirm>(&confirmation),
        fixture.daemon.call::<ops::Confirm>(&confirmation)
    );
    let (accepted, other) = match (first.reply, second.reply) {
        (Reply::Completed { result }, other) | (other, Reply::Completed { result }) => {
            (result, other)
        }
        replies => panic!("exactly one confirmation completes: {replies:?}"),
    };
    assert!(
        matches!(
            &other,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                reason: Some(reason),
                ..
            } if reason == "activation already completed"
        ),
        "the concurrent confirmation: {other:?}"
    );
    assert_eq!(accepted.generation, Generation(1));
    assert!(accepted.seq.0 > 0);
    // A completed activation cannot be confirmed again.
    assert_eq!(
        confirm_refusal(&fixture, &confirmation).await,
        (
            Outcome::PolicyDenied,
            Some("activation already completed".into())
        )
    );
    ceremony.passed();
    // §17.5, §7.11: S2 is never delivered to an unconfined local-API caller (SC-3, X0), even
    // for this activated, in-policy secret and its own use; nothing reaches the API.
    let policy: rtk_secrets::policy::UsePolicy = rtk_codec::from_slice(&proposal.decision).unwrap();
    let response = fixture
        .daemon
        .call::<ops::SecretUse>(&SecretUseRequest {
            space: fixture.up.solo.space,
            request: RequestId::from_bytes([50; 16]),
            handle,
            use_name: policy.uses[0].name.clone(),
            args: serde_json::json!({}),
            deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(DurationMs::from_mins(1)),
        })
        .await;
    assert!(
        matches!(
            response.reply,
            Reply::Reported {
                outcome: Outcome::UnsupportedForRecipient,
                ..
            }
        ),
        "unconfined secret.use: {:?}",
        response.reply
    );
    assert_eq!(fixture.api.authorized() + fixture.api.refused(), 0);
    secret::scan_endpoint(&scanner, endpoint_pid);
    // A burn in one of the caller's spaces is ordinary authority-feed content: every later
    // secret use still refreshes its authority from the feed (§8.5, §7.11).
    fixture.send_and_burn("burned before the secret use").await;
    // The unpinned request prints the proxy's CONNECT status: a refusal by the sidecar, not a
    // tool without a route.
    let command = "env; curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\" || exit 91; printf '\\n'; if curl --fail --silent --show-error --write-out 'UNPINNED_CONNECT=%{http_connect}\\n' -H \"Authorization: Bearer $CREDENTIAL\" \"$2/resource\" 2>/dev/null; then exit 92; fi; sleep 2";
    let pinned = fixture.api.origin();
    let unpinned = fixture.other.origin();
    let arguments = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        command,
        "tool",
        &pinned,
        &unpinned,
    ];
    let (finished, stopped) = tokio::sync::oneshot::channel();
    let request = async {
        let response = fixture.daemon.cli(&arguments, None).await;
        let _ = finished.send(());
        response
    };
    let observer = async {
        tokio::select! {
            _ = stopped => fixture.api.authorized() > 0,
            observed = tokio::time::timeout(support::WAIT, async {
                while fixture.api.authorized() == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                secret::scan_endpoint(&scanner, endpoint_pid);
            }) => observed.is_ok(),
        }
    };
    let ((status, response), observed) = tokio::join!(request, observer);
    assert!(
        status.success(),
        "confined run must complete: {response}; daemon diagnostics: {}; broker diagnostics: {}",
        String::from_utf8_lossy(&fixture.daemon.process.as_ref().unwrap().stderr()),
        String::from_utf8_lossy(&fixture.broker.as_ref().unwrap().stderr())
    );
    assert!(observed, "the pinned fake must see the credential");
    assert_eq!(fixture.api.authorized(), 1);
    assert_eq!(fixture.api.refused(), 0);
    assert_eq!(fixture.other.authorized(), 0);
    assert_eq!(fixture.other.refused(), 0);
    // The run returns the tool's exit status and its scrubbed stdout and stderr (§7.11), and
    // keeps none of it.
    let run: RunResult = serde_json::from_value(response["reply"]["result"].clone()).unwrap();
    assert_eq!(run.enforcement, EnforcementClass::X2);
    assert_eq!(run.exit, Some(0), "tool output: {}", run.output);
    assert!(scanner.scan(run.output.as_bytes()).is_empty());
    let placeholder = |output: &str| {
        output
            .lines()
            .find_map(|line| line.strip_prefix("CREDENTIAL="))
            .map(str::to_owned)
    };
    // The custodian's proxy mints the placeholder random throughout: forty lowercase letters
    // and digits, with no fixed part a short value could fall into.
    let minted = |placeholder: &str| {
        placeholder.len() == 40
            && placeholder
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    let first = placeholder(&run.output).expect("the tool's environment holds a placeholder");
    assert!(minted(&first), "placeholder: {first}");
    assert!(run.output.contains("{\"authorized\":true}"));
    assert!(
        run.output.contains("UNPINNED_CONNECT=403"),
        "the sidecar refuses the unpinned origin at CONNECT: {}",
        run.output
    );
    assert!(
        !fixture.daemon.state.path().join("secret-runs").exists(),
        "no tool output is kept"
    );
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await,
    );
    assert_eq!(view.handle.decode().unwrap().budget_remaining(), Some(1));
    let page = completed(
        fixture
            .daemon
            .call::<ops::SecretList>(&PageRequest {
                space: Some(fixture.up.solo.space),
                cursor: None,
                limit: 10,
            })
            .await,
    );
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].handle.decode().unwrap().id(), handle);
    // §21.2: what the program says of a value that was really used, its ledger and its diagram
    // included, never holds the value.
    let explained = fixture
        .daemon
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Secret(handle),
            diagram: true,
        })
        .await;
    let said = serde_json::to_vec(&explained).unwrap();
    assert!(scanner.scan(&said).is_empty());
    let explained = completed(explained);
    let trace = explained.secret.unwrap();
    assert_eq!(trace.handle.decode().unwrap().id(), handle);
    assert_eq!(trace.uses.len(), 1, "the use is in the explanation");
    assert_eq!(trace.spending, 1);
    // Ten a minute at the one custodian that holds it, and no opacity for a pass-through use.
    let detail = &explained.detail.as_ref().unwrap()["composed"];
    let report = detail.to_string();
    assert!(
        report.contains(r#""aggregate_rate":{"per":60000,"uses":10}"#),
        "{report}"
    );
    assert!(report.contains("secrets-opacity-pass-through"), "{report}");
    assert!(explained.mermaid.is_some());
    // The second use spends the slice's last unit. The third is refused by the custodian and
    // the run reports that exact outcome, not a generic failure (§7.11 partitioned budgets).
    let use_once = "printf 'CREDENTIAL=%s\\n' \"$CREDENTIAL\"; curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"";
    let once = [
        "run",
        "--secret",
        &mount,
        "--enforcement",
        "X2",
        "--",
        "/usr/bin/sh",
        "-c",
        use_once,
        "tool",
        &pinned,
    ];
    let (status, response) = fixture.daemon.cli(&once, None).await;
    assert!(status.success(), "second use: {response}");
    assert_eq!(fixture.api.authorized(), 2);
    let run: RunResult = serde_json::from_value(response["reply"]["result"].clone()).unwrap();
    assert_eq!(run.exit, Some(0), "tool output: {}", run.output);
    // Each run's placeholder is fresh: the custodian's proxy mints it for that run only.
    let second = placeholder(&run.output).expect("the second run's placeholder");
    assert!(minted(&second), "placeholder: {second}");
    assert_ne!(second, first);
    let (status, response) = fixture.daemon.cli(&once, None).await;
    assert!(!status.success());
    assert_eq!(
        response["reply"]["outcome"], "secret-budget-exhausted",
        "third use: {response}"
    );
    assert_eq!(
        fixture.api.authorized(),
        2,
        "an exhausted budget sends nothing"
    );
    secret::scan_endpoint(&scanner, endpoint_pid);
    // The custodian shares the PostgreSQL cluster. Inspect only the three broker databases
    // for metadata and the whole cluster for the value.
    let metadata =
        CanaryScanner::new([display, origin.as_str(), address].map(|v| Canary::new(v).unwrap()))
            .unwrap();
    nothing_leaked(fixture, scanner, metadata).await;
}
/// Ends every program of `fixture` and looks for the value in all that was stored or logged, and for
/// `metadata` in what the server stored or logged.
#[cfg(target_os = "linux")]
async fn nothing_leaked(
    mut fixture: secret::Fixture,
    scanner: CanaryScanner,
    metadata: CanaryScanner,
) {
    drop(fixture.daemon.process.take());
    let mut broker = fixture.broker.take().unwrap();
    broker.signal(nix::sys::signal::Signal::SIGINT);
    assert!(broker.wait().await.success());
    let stdout = broker.stdout();
    assert!(String::from_utf8_lossy(&stdout).contains("rtk-broker listening on "));
    for output in [stdout, broker.stderr()] {
        assert!(scanner.scan(&output).is_empty());
        assert!(metadata.scan(&output).is_empty());
    }
    broker_rows::inspect(&fixture.env, fixture.up.solo.space, |store, table, row| {
        for value in row {
            assert!(scanner.scan(value).is_empty(), "value in {store}.{table}");
            let hits = metadata.scan(value);
            assert!(hits.is_empty(), "metadata in {store}.{table}: {hits:?}");
        }
    })
    .await;
    fixture.stop().await;
    let checked = |probe: &CanaryScanner, root: &Path| {
        let mut files = 0;
        scan_files(probe, root, &mut files);
        assert!(files > 0, "empty scan of {}", root.display());
    };
    checked(&scanner, fixture.daemon.state.path());
    checked(&scanner, fixture.second.path());
    checked(&scanner, fixture.env.dir.path());
    // The diagnostic log of every program above.
    checked(&scanner, &rtk_testkit::test_logs());
    checked(&metadata, &fixture.env.path("secret-broker"));
    if let Some(pg) = &fixture.env.pg {
        checked(&scanner, pg.cluster.primary().data_dir());
    } else {
        checked(&metadata, fixture.env.dir.path());
    }
}
#[cfg(target_os = "linux")]
async fn confirm_refusal(
    fixture: &secret::Fixture,
    request: &ConfirmRequest,
) -> (rtk_types::Outcome, Option<String>) {
    match fixture.daemon.call::<ops::Confirm>(request).await.reply {
        Reply::Reported {
            outcome, reason, ..
        } => (outcome, reason),
        reply => panic!("the ceremony guard must refuse, got {reply:?}"),
    }
}

/// Every activation guard (§20.1, §7.11 CI-3′ and D4) is reached by an input that is valid in
/// every other respect, so each assertion fails if its own guard is removed.
#[cfg(target_os = "linux")]
async fn ceremony_guards(fixture: &secret::Fixture, proposal: &rtk_proto::Proposal) {
    use rtk_proto::{CeremonyChannel, CeremonyDecision, RenderedDigest};
    use rtk_types::*;
    use secret::Fixture;
    let grants = fixture.grants(proposal);
    let digest = rtkd_core::ops::secret::render_activation(proposal, &grants)
        .unwrap()
        .1;
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let keys = &fixture.keys;
    let confirmed = |key, device, rendered, channel, decision, at, grants: &[_]| {
        Fixture::crafted(
            proposal, key, device, rendered, channel, decision, at, grants,
        )
    };
    // The importing device cannot confirm its own import, even with everything else right.
    let own = confirmed(
        &keys.importing_device,
        fixture.importing,
        digest,
        CeremonyChannel::SeparateDevice,
        CeremonyDecision::Confirm,
        now,
        &grants,
    );
    assert_eq!(
        confirm_refusal(fixture, &own).await.0,
        Outcome::SeparationRequired
    );
    // A device outside the principal's authenticated device set confirms nothing.
    let stranger = confirmed(
        &keys.confirming_device,
        DeviceId::from_bytes([77; 16]),
        digest,
        CeremonyChannel::SeparateDevice,
        CeremonyDecision::Confirm,
        now,
        &grants,
    );
    assert_eq!(
        confirm_refusal(fixture, &stranger).await.0,
        Outcome::NotAdmitted
    );
    // A separate-device confirmation of the activation alone does not attest the grants: a
    // controller key reachable on this CC-3 host is not a separated decision.
    let policy: rtk_secrets::policy::UsePolicy = rtk_codec::from_slice(&proposal.decision).unwrap();
    let activation_only = RenderedDigest(
        rtk_proto::tagged_digest("ratatoskr.secret.activate-import-and-grants", &policy).unwrap(),
    );
    let evidence = Some("creator controller grant evidence".to_owned());
    for rendered in [activation_only, RenderedDigest([9; 32])] {
        let request = confirmed(
            &keys.confirming_device,
            fixture.confirming,
            rendered,
            CeremonyChannel::SeparateDevice,
            CeremonyDecision::Confirm,
            now,
            &grants,
        );
        assert_eq!(
            confirm_refusal(fixture, &request).await,
            (Outcome::CeremonyRequired, evidence.clone())
        );
    }
    // The confirming device's signature cannot turn a shared shell into a separated
    // decision. A touch cannot stand in for this controller grant either.
    for channel in [
        CeremonyChannel::SharedShell,
        CeremonyChannel::HardwareAuthenticator(Box::new(rtk_proto::Presence {
            key: rtk_proto::ControllerKeyId::from_bytes([1; 32]),
            signature: rtk_proto::ControllerSignature::WebAuthn {
                authenticator_data: vec![1],
                client_data_json: vec![1],
                signature: vec![1],
            },
        })),
    ] {
        let request = confirmed(
            &keys.confirming_device,
            fixture.confirming,
            digest,
            channel,
            CeremonyDecision::Confirm,
            now,
            &grants,
        );
        assert_eq!(
            confirm_refusal(fixture, &request).await.0,
            Outcome::SeparationRequired
        );
    }
    // A declined decision, one dated before the proposal existed, or one dated in the future
    // (still within the proposal's lifetime) binds nothing. An expired proposal is
    // `expired_activation`'s case.
    let binding = Some("secret activation binding".to_owned());
    for (decision, at) in [
        (CeremonyDecision::Decline, now),
        (
            CeremonyDecision::Confirm,
            Timestamp::from_millis(proposal.created_at.as_millis() - 1),
        ),
        (
            CeremonyDecision::Confirm,
            now.saturating_add(DurationMs::from_mins(2)),
        ),
    ] {
        let request = confirmed(
            &keys.confirming_device,
            fixture.confirming,
            digest,
            CeremonyChannel::SeparateDevice,
            decision,
            at,
            &grants,
        );
        assert_eq!(
            confirm_refusal(fixture, &request).await,
            (Outcome::CeremonyRequired, binding.clone())
        );
    }
    // Activating a pass-through use needs the creator controller's grant for it.
    let ungranted = confirmed(
        &keys.confirming_device,
        fixture.confirming,
        rtkd_core::ops::secret::render_activation(proposal, &[])
            .unwrap()
            .1,
        CeremonyChannel::SeparateDevice,
        CeremonyDecision::Confirm,
        now,
        &[],
    );
    assert_eq!(
        confirm_refusal(fixture, &ungranted).await,
        (
            Outcome::CeremonyRequired,
            Some("a controller's grant is required for each use that needs one".into())
        )
    );
}

/// §7.11 steps 5–7: a use's rate is charged once, when the use is admitted; returning that
/// use's scrubbed output is part of the same use. With a rate of one use a minute, the one
/// permitted use reaches the destination and the run returns its scrubbed output.
#[cfg(target_os = "linux")]
async fn one_use_per_minute(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let mut fixture = secret::Fixture::new(backend, &canary).await;
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            metadata["policy"]["contained_uses"][0]["rate"] =
                serde_json::json!({"uses": 1, "per": 60_000});
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let response = use_once(&fixture, handle).await;
    assert!(
        ran(&response),
        "a single admitted use returns its scrubbed output: {response}"
    );
    let run: RunResult = serde_json::from_value(response["reply"]["result"].clone()).unwrap();
    assert!(
        run.output.contains("{\"authorized\":true}"),
        "{}",
        run.output
    );
    assert!(scanner.scan(run.output.as_bytes()).is_empty());
    assert_eq!(fixture.api.authorized(), 1);
    // §2 P2. The ledger survives a restart. Merely inspecting it must never
    // publish a service to the group or repeat the use.
    fixture.restart(None).await;
    let space = fixture.up.solo.space;
    let args = serde_json::json!({"space":space}).to_string();
    let (status, answer) = fixture
        .daemon
        .cli(&["egress", "status", "--args", &args], None)
        .await;
    assert!(status.success(), "{answer}");
    let view: SpaceView = serde_json::from_value(answer["reply"]["result"].clone()).unwrap();
    assert_eq!(view.secret_destination_check, None);
    let [gap] = view.secret_destination_gaps.as_slice() else {
        panic!("expected one private destination warning")
    };
    let origin = fixture.api.origin();
    assert!(gap.contains(&origin) && !gap.contains(&handle.to_string()));
    assert!(!view.label_text.contains(&origin));
    let before = completed(
        fixture
            .daemon
            .call::<ops::SpaceInventory>(&SpaceRequest { space })
            .await,
    );
    assert!(!before.declared_destinations.contains(&origin));
    let (_, command) = gap.split_once("rtk egress refresh --args '").unwrap();
    let (request, _) = command.split_once('\'').unwrap();
    assert!(!request.contains(&origin));
    assert!(serde_json::from_str::<EgressRefreshRequest>(request).is_err());
    let mut input: serde_json::Value = serde_json::from_str(request).unwrap();
    input["secret_destination"]["operator"] = "example-service".into();
    input["secret_destination"]["infrastructure"] = "example-infrastructure".into();
    let mut mixed = input.clone();
    mixed["models"] = serde_json::json!([]);
    let (status, answer) = fixture
        .daemon
        .cli(&["egress", "refresh", "--args", &mixed.to_string()], None)
        .await;
    assert!(!status.success(), "{answer}");
    assert_eq!(answer["reply"]["outcome"], "malformed");

    // State the models separately. Neither this nor a renewal may publish a private hint.
    let (status, answer) = fixture
        .daemon
        .cli(
            &[
                "egress",
                "declare",
                "--space",
                &space.to_string(),
                "--model",
                "local",
            ],
            None,
        )
        .await;
    assert!(status.success(), "{answer}");
    let stated = completed(
        fixture
            .daemon
            .call::<ops::SpaceInventory>(&SpaceRequest { space })
            .await,
    );
    assert!(stated.declared_destinations.contains("local model"));
    assert!(!stated.declared_destinations.contains(&origin));
    let request = input.to_string();
    let (status, answer) = fixture
        .daemon
        .cli(&["egress", "refresh", "--args", &request], None)
        .await;
    assert!(status.success(), "{answer}");
    let (status, answer) = fixture
        .daemon
        .cli(&["egress", "refresh", "--args", &args], None)
        .await;
    assert!(status.success(), "{answer}");
    let after = completed(
        fixture
            .daemon
            .call::<ops::SpaceInventory>(&SpaceRequest { space })
            .await,
    );
    assert!(after.declared_destinations.contains("local model"));
    assert!(
        after
            .declared_destinations
            .contains(&format!("secret-use destination \"{origin}\""))
    );
    let view = completed(
        fixture
            .daemon
            .call::<ops::SpaceGet>(&SpaceRequest { space })
            .await,
    );
    assert!(view.secret_destination_gaps.is_empty());
    assert_eq!(view.secret_destination_check, None);
    assert_eq!(fixture.api.authorized(), 1);
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_permitted_use_returns_its_scrubbed_output_sqlite() {
    one_use_per_minute(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_permitted_use_returns_its_scrubbed_output_postgres() {
    one_use_per_minute(common::Backend::Postgres).await;
}

/// §20.1 (the decision is the exact authorized one, within its expiry): a confirmation that
/// was valid when the separate device signed it activates nothing once its proposal expired.
#[cfg(target_os = "linux")]
async fn expired_activation(backend: common::Backend) {
    use rtk_proto::{CeremonyChannel, CeremonyDecision};
    use rtk_types::*;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(backend, &canary).await;
    let (_, proposal) = fixture
        .import_expiring(&canary, DurationMs::from_secs(8))
        .await;
    let grants = fixture.grants(&proposal);
    let digest = rtkd_core::ops::secret::render_activation(&proposal, &grants)
        .unwrap()
        .1;
    // Confirmed when the proposal was made: valid in every respect until the daemon's own clock
    // passes the proposal's expiry, however long this test took to get here.
    let confirmation = secret::Fixture::crafted(
        &proposal,
        &fixture.keys.confirming_device,
        fixture.confirming,
        digest,
        CeremonyChannel::SeparateDevice,
        CeremonyDecision::Confirm,
        proposal.created_at,
        &grants,
    );
    let wait = proposal
        .expiry
        .saturating_since(rtk_env::Clock::now(&rtk_env::SystemClock));
    tokio::time::sleep(std::time::Duration::from_millis(wait.as_millis() + 200)).await;
    assert_eq!(
        confirm_refusal(&fixture, &confirmation).await,
        (
            Outcome::CeremonyRequired,
            Some("secret activation binding".to_owned())
        )
    );
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_activation_proposal_activates_nothing_sqlite() {
    expired_activation(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_activation_proposal_activates_nothing_postgres() {
    expired_activation(common::Backend::Postgres).await;
}

/// D4: a confirmed grant is already visible before any use. Two first
/// mounts and a restart do not create new grants. A rotation does.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pass_through_grants_follow_activation_and_rotation() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await,
    );
    let label = format!("revealed by equivalence to {}", fixture.up.principal);
    assert!(view.handle.decode().unwrap().labels().contains(&label));
    let grants = fixture.ledger(handle).await;
    assert_eq!(grants.len(), 1);
    let grant = &grants[0];
    assert_eq!(grant.event, rtk_custodian::LedgerEvent::Grant);
    assert!(grant.reveal_equivalent && grant.stamp.is_none());
    assert_eq!(grant.use_name, "contained-0");
    assert_eq!(grant.destination, fixture.api.origin());
    let scope = grant.scope.unwrap();
    assert_eq!(scope.generation.0, 1);
    assert_eq!(scope.grantee, Some(fixture.up.principal));
    fixture.restart(None).await;
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    let tool = r#"curl --silent --fail -H "Authorization: Bearer $CREDENTIAL" "$1/resource""#;
    let args = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        tool,
        "tool",
        &pinned,
    ];
    let (a, b) = tokio::join!(
        fixture.daemon.cli(&args, None),
        fixture.daemon.cli(&args, None)
    );
    assert!(a.0.success() && b.0.success());
    assert_eq!(fixture.api.authorized(), 2);
    fixture.restart(None).await;
    let (_, proposal) = fixture
        .generate(
            serde_json::json!({"kind":"token","bytes":32}),
            Some(handle),
            |_| {},
        )
        .await;
    let proposal = proposal.expect_err("a new grant");
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    let grants: Vec<_> = fixture
        .ledger(handle)
        .await
        .into_iter()
        .filter(|e| e.event == rtk_custodian::LedgerEvent::Grant)
        .collect();
    assert_eq!(grants.len(), 2);
    assert_eq!(grants[0], *grant);
    assert_eq!(grants[1].scope.unwrap().generation.0, 2);
    assert_eq!(grants[1].use_name, "contained-0");
    assert_ne!(grants[1].scope.unwrap().grant_digest, scope.grant_digest);
    fixture.stop().await;
}

/// §7.11 "Process forms" and "Routing a credential-bearing tool": a tool runs unchanged wherever it
/// reads its credential. It finds only a placeholder there, and the service gets the value where
/// the tool put the placeholder.
#[cfg(target_os = "linux")]
async fn placed(form: serde_json::Value, flag: &str, tool: &str) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            let granted = &mut metadata["policy"]["contained_uses"][0];
            granted["form"] = form;
            granted["destination"]
                .as_object_mut()
                .unwrap()
                .remove("method");
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let pinned = fixture.api.origin();
    let mut mount = format!("{handle}@{pinned}");
    if flag != "--secret-stdin" {
        mount.insert_str(0, "CREDENTIAL=");
    }
    // The tool shows what it was given, then uses it.
    let tool = format!("{tool}\nprintf 'HELD=%s\\n' \"$key\"");
    let arguments = [
        "run",
        flag,
        &mount,
        "--",
        "/usr/bin/sh",
        "-ec",
        &tool,
        "tool",
        &pinned,
    ];
    let (status, response) = fixture.daemon.cli(&arguments, None).await;
    assert!(status.success(), "run with {flag}: {response}");
    let run: RunResult = serde_json::from_value(response["reply"]["result"].clone()).unwrap();
    assert_eq!(run.exit, Some(0), "tool output: {}", run.output);
    assert_eq!((fixture.api.authorized(), fixture.api.refused()), (1, 0));
    let held = run.output.split("HELD=").nth(1).unwrap().trim();
    assert!(!held.is_empty(), "the tool read something");
    assert!(scanner.scan(run.output.as_bytes()).is_empty());
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_that_reads_a_file_logs_in_with_http_basic() {
    placed(
        serde_json::json!({"kind": "http-basic"}),
        "--secret-file",
        r#"key=$(cat "$CREDENTIAL"); curl --fail --silent -u "me:$key" "$1/resource/login""#,
    )
    .await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_that_reads_its_input_fills_a_form() {
    placed(
        serde_json::json!({"kind": "form-fill", "field": "password"}),
        "--secret-stdin",
        r#"key=$(cat); curl --fail --silent --data-urlencode "password=$key" "$1/resource/login""#,
    )
    .await;
}
/// The policy says where the program reads; the program says where its service wants the value.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_granted_file_holds_the_placeholder_at_its_own_path() {
    placed(
        serde_json::json!({"kind": "file", "path": "/tmp/service-key"}),
        "--secret",
        r#"key=$(cat /tmp/service-key); curl --fail --silent -H "Authorization: Bearer $key" "$1/resource""#,
    )
    .await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_granted_input_holds_the_placeholder() {
    placed(
        serde_json::json!({"kind": "stdin"}),
        "--secret",
        r#"key=$(cat); curl --fail --silent -u "me:$key" "$1/resource/login""#,
    )
    .await;
}

/// SEC-7.11-REVOKE-BURN: revoking a secret stops its later uses. The creator's custodian stops
/// first; the broker, as every deployment runs it, commits the revocation to the authority journal
/// of the space.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_use_reply_is_published_once_even_after_revocation() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    fixture
        .restart(Some(
            "secret.use.after_answer=crash,secret.use.before_queue=error",
        ))
        .await;
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    let tool = r#"curl --silent -H "Authorization: Bearer $CREDENTIAL" "$1/resource""#;
    let _ = fixture
        .daemon
        .run_cli(
            true,
            &[
                "run",
                "--secret",
                &mount,
                "--",
                "/usr/bin/sh",
                "-c",
                tool,
                "tool",
                &pinned,
            ],
            None,
        )
        .await;
    assert_eq!(fixture.api.authorized(), 1);
    assert!(
        String::from_utf8_lossy(&fixture.daemon.process.as_ref().unwrap().stderr())
            .contains("rtk failpoint secret.use.after_answer: crash")
    );
    fixture.restart(Some("secret.use.before_queue=error")).await;
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await,
    );
    assert_eq!(view.handle.decode().unwrap().budget_remaining(), Some(1));
    completed(
        fixture
            .daemon
            .call::<ops::SecretRevoke>(&SecretRequest { handle })
            .await,
    );
    assert!(
        !fixture
            .ledger(handle)
            .await
            .iter()
            .any(|entry| entry.stamp.is_some())
    );
    for _ in 0..2 {
        fixture.restart(None).await;
        let spends = tokio::time::timeout(support::WAIT, async {
            loop {
                let entries = fixture.ledger(handle).await;
                let spends: Vec<_> = entries
                    .into_iter()
                    .filter(|entry| entry.stamp.is_some())
                    .collect();
                if !spends.is_empty() {
                    break spends;
                }
                fixture.restart(None).await;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        })
        .await
        .expect("the space received the signed debit");
        assert_eq!(spends.len(), 1);
        assert_eq!(spends[0].scope.unwrap().space, fixture.up.solo.space);
        assert!(matches!(
            spends[0].stamp,
            Some(rtk_secrets::budget::SpendStamp::Partitioned { ordinal: 1, .. })
        ));
        assert!(spends[0].attempt.is_some());
        assert!(spends[0].outcome.is_none());
        assert_eq!(fixture.api.authorized(), 1);
    }
    fixture.stop().await;
}

#[cfg(target_os = "linux")]
async fn revoke_then_run(backend: common::Backend, used_first: bool) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(backend, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    let use_once = "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"";
    let once = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        use_once,
        "tool",
        &pinned,
    ];
    if used_first {
        let (status, response) = fixture.daemon.cli(&once, None).await;
        assert!(status.success(), "use before revocation: {response}");
        assert_eq!(response["reply"]["result"]["exit"], 0, "{response}");
        assert_eq!(fixture.api.authorized(), 1);
    }
    // Before the first use the creator's custodian does not hold the secret yet: it records
    // the revocation as terminal, so the envelope the endpoint carries is never accepted.
    completed(
        fixture
            .daemon
            .call::<ops::SecretRevoke>(&SecretRequest { handle })
            .await,
    );
    let (status, response) = fixture.daemon.cli(&once, None).await;
    assert!(!status.success());
    assert_eq!(
        response["reply"]["outcome"], "secret-use-denied",
        "use after revocation: {response}"
    );
    assert_eq!(
        fixture.api.authorized(),
        usize::from(used_first),
        "a revoked secret is never used"
    );
    fixture.stop().await;
}

/// §14.5: a tool that already runs with a secret ends once work is stopped in the secret's space,
/// though it asks nothing that a gate could refuse, and no other starts.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_of_execution_ends_a_tool_that_runs_with_a_secret() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let space = fixture.up.solo.space;
    fixture.grant_own_rights(space, &["andon"]).await;
    let (handle, proposal) = fixture.import(&canary).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    let tool = "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"; sleep 90";
    let arguments = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        tool,
        "tool",
        &pinned,
    ];
    let stop = async {
        while fixture.api.authorized() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let answer = fixture
            .daemon
            .call::<ops::Andon>(&AndonRequest {
                space,
                scope: AndonTarget::Space,
                control: rtk_proto::AndonControl::StopExecution,
                raised: true,
            })
            .await;
        assert!(
            matches!(
                answer.reply,
                Reply::Reported {
                    outcome: rtk_types::Outcome::DurablyQueued,
                    ..
                }
            ),
            "{answer:?}"
        );
    };
    let ((status, response), ()) =
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            tokio::join!(fixture.daemon.cli(&arguments, None), stop)
        })
        .await
        .expect("the tool ends long before it is done");
    assert!(!status.success());
    assert_eq!(response["reply"]["outcome"], "policy-denied", "{response}");
    let (status, _) = fixture.daemon.cli(&arguments, None).await;
    assert!(!status.success());
    assert_eq!(fixture.api.authorized(), 1, "no tool runs after the stop");
    fixture.stop().await;
}
/// §7.11 scrubbing, §17.5 (the endpoint never receives a secret value): a pinned destination
/// that reflects the credential transformed hands the confined tool a value it can recover and
/// print. Its stdout and stderr go only to the custodian's session, so the endpoint process
/// never holds the value, even while the tool runs: it receives the output scrubbed.
#[cfg(target_os = "linux")]
async fn transformed_echo(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let mut fixture = secret::Fixture::new(backend, &canary).await;
    let endpoint_pid = fixture.daemon.process.as_ref().unwrap().child.id();
    // Uses enough that only the boundary, never the budget, stops the last request.
    let principal = fixture.up.principal;
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            metadata["policy"]["budget"] = serde_json::json!({"mode": "partitioned", "uses": 4, "slices": [{"recipient": principal, "size": 4}]});
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    // The tool undoes the destination's transformation and prints the value, then waits.
    let tool = "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource/echo\" | rev; printf '\\nRECOVERED\\n'; sleep 4";
    let arguments = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        tool,
        "tool",
        &pinned,
    ];
    let (finished, stopped) = tokio::sync::oneshot::channel();
    let request = async {
        let response = fixture.daemon.cli(&arguments, None).await;
        let _ = finished.send(());
        response
    };
    let observer = async {
        tokio::select! {
            _ = stopped => false,
            observed = tokio::time::timeout(support::WAIT, async {
                while fixture.api.authorized() == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                // The tool has printed the recovered value by now and is still running.
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                secret::scan_endpoint(&scanner, endpoint_pid);
            }) => observed.is_ok(),
        }
    };
    let ((status, response), observed) = tokio::join!(request, observer);
    assert!(status.success(), "echo run: {response}");
    assert!(
        observed,
        "the endpoint was scanned while the tool held the value"
    );
    let run: RunResult = serde_json::from_value(response["reply"]["result"].clone()).unwrap();
    assert_eq!(run.exit, Some(0), "tool output: {}", run.output);
    assert!(
        run.output.contains(&handle.to_string()) && run.output.contains("RECOVERED"),
        "the recovered value comes back as the handle: {}",
        run.output
    );
    assert!(scanner.scan(run.output.as_bytes()).is_empty());
    secret::scan_endpoint(&scanner, endpoint_pid);
    // The recovered value rides the tool's next request to the pinned API: custody refuses
    // that request before any of it reaches the endpoint, the journal or the destination.
    let tool = "recovered=$(curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource/echo\" | rev); curl --silent -H \"Authorization: Bearer $CREDENTIAL\" -H \"X-Returned: $recovered\" \"$1/resource\"; printf '\\nSECOND\\n'; sleep 4";
    let arguments = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        tool,
        "tool",
        &pinned,
    ];
    let (finished, stopped) = tokio::sync::oneshot::channel();
    let request = async {
        let response = fixture.daemon.cli(&arguments, None).await;
        let _ = finished.send(());
        response
    };
    let observer = async {
        tokio::select! {
            _ = stopped => false,
            observed = tokio::time::timeout(support::WAIT, async {
                while fixture.api.authorized() < 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                // The refused second request has been made by now; the tool still runs.
                tokio::time::sleep(std::time::Duration::from_millis(2000)).await;
                secret::scan_endpoint(&scanner, endpoint_pid);
            }) => observed.is_ok(),
        }
    };
    let ((status, response), observed) = tokio::join!(request, observer);
    assert!(status.success(), "second-request run: {response}");
    assert!(
        observed,
        "the endpoint was scanned after the refused request"
    );
    let run: RunResult = serde_json::from_value(response["reply"]["result"].clone()).unwrap();
    assert!(run.output.contains("SECOND"), "tool output: {}", run.output);
    assert_eq!(
        run.refusals,
        [rtk_types::Outcome::SecretUseDenied { reason: None }],
        "the run names the request that was refused after its use"
    );
    assert!(scanner.scan(run.output.as_bytes()).is_empty());
    assert_eq!(
        (fixture.api.authorized(), fixture.api.refused()),
        (2, 0),
        "only the echo request reached the API"
    );
    secret::scan_endpoint(&scanner, endpoint_pid);
    // R5: the API returns the credential as a response header's name. Custody drops that header
    // before the response reaches the endpoint's gate or the tool, which prints every header.
    let tool = "curl --fail --silent --show-error --dump-header - -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource/named\"; printf '\\nNAMED\\n'; sleep 3";
    let arguments = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        tool,
        "tool",
        &pinned,
    ];
    let (finished, stopped) = tokio::sync::oneshot::channel();
    let request = async {
        let response = fixture.daemon.cli(&arguments, None).await;
        let _ = finished.send(());
        response
    };
    let observer = async {
        tokio::select! {
            _ = stopped => false,
            observed = tokio::time::timeout(support::WAIT, async {
                while fixture.api.authorized() < 3 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                // The response has crossed to the tool by now; the tool still runs.
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                secret::scan_endpoint(&scanner, endpoint_pid);
            }) => observed.is_ok(),
        }
    };
    let ((status, response), observed) = tokio::join!(request, observer);
    assert!(status.success(), "header-name run: {response}");
    assert!(observed, "the endpoint was scanned while the tool ran");
    let run: RunResult = serde_json::from_value(response["reply"]["result"].clone()).unwrap();
    assert_eq!(run.exit, Some(0), "tool output: {}", run.output);
    assert!(
        run.output.contains("named") && run.output.contains("NAMED"),
        "tool output: {}",
        run.output
    );
    assert!(
        !run.output.contains(&handle.to_string()),
        "the header never reached the tool: {}",
        run.output
    );
    assert!(scanner.scan(run.output.as_bytes()).is_empty());
    assert_eq!(fixture.api.authorized(), 3);
    secret::scan_endpoint(&scanner, endpoint_pid);
    fixture.stop().await;
    let mut files = 0;
    scan_files(&scanner, fixture.daemon.state.path(), &mut files);
    scan_files(&scanner, fixture.env.dir.path(), &mut files);
    if let Some(pg) = &fixture.env.pg {
        scan_files(&scanner, pg.cluster.primary().data_dir(), &mut files);
    }
    assert!(
        files > 10,
        "endpoint, custodian, broker and journal stores were scanned"
    );
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transformed_echo_never_reaches_the_endpoint_sqlite() {
    transformed_echo(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transformed_echo_never_reaches_the_endpoint_postgres() {
    transformed_echo(common::Backend::Postgres).await;
}

/// R4 and R2 end to end (§7.11 Tier L; bounds table: N_try): a four-digit credential's `rtk run`
/// returns the API's ordinary response and the tool's output unchanged, each checked once
/// against N_try. When the pinned API reflects the tool's thirteen guesses, one of them the
/// value, the tool receives the handle in place of the whole response, and its output is the
/// handle alone, so which guess matched never shows; the lineage then compares nothing more, and
/// the next run is refused `bound-violated` before the API sees it.
#[cfg(target_os = "linux")]
async fn tier_l_releases(backend: common::Backend) {
    let canary = Canary::new(b"4271".to_vec()).unwrap();
    let mut fixture = secret::Fixture::new(backend, &canary).await;
    let principal = fixture.up.principal;
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            // A four-digit value is Tier L, whose charged-release cap is zero.
            metadata["policy"]["q_l"] = 0.into();
            metadata["policy"]["budget"] = serde_json::json!({"mode": "partitioned", "uses": 4, "slices": [{"recipient": principal, "size": 4}]});
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    let run = |tool: &'static str| {
        let mount = mount.clone();
        let pinned = pinned.clone();
        let fixture = &fixture;
        async move {
            let arguments = [
                "run",
                "--secret",
                &mount,
                "--",
                "/usr/bin/sh",
                "-c",
                tool,
                "tool",
                &pinned,
            ];
            fixture.daemon.cli(&arguments, None).await
        }
    };
    let (status, response) = run(
        "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"; printf '\\nORDINARY\\n'",
    )
    .await;
    assert!(status.success(), "ordinary run: {response}");
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone()).unwrap();
    assert_eq!(result.exit, Some(0), "tool output: {}", result.output);
    assert_eq!(result.output, "{\"authorized\":true}\nORDINARY\n");
    let (status, response) = run(
        "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource/reflect?c=1000,1001,1002,1003,1004,1005,1006,1007,1008,1009,1010,1011,4271\"; printf '\\nREFLECTED\\n'",
    )
    .await;
    assert!(status.success(), "reflected run: {response}");
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone()).unwrap();
    assert_eq!(
        result.output,
        handle.to_string(),
        "the output is withheld whole"
    );
    assert_eq!(fixture.api.authorized(), 2);
    let (status, response) = run(
        "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"",
    )
    .await;
    assert!(!status.success());
    assert_eq!(
        response["reply"]["outcome"],
        rtk_types::Outcome::BoundViolated {
            parameter: rtk_types::Param::NTry
        }
        .to_string(),
        "after a match: {response}"
    );
    assert_eq!(
        (fixture.api.authorized(), fixture.api.refused()),
        (2, 0),
        "the refused run never reached the API"
    );
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_run_releases_output_and_reflected_guesses_only_as_a_whole_sqlite() {
    tier_l_releases(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tier_l_run_releases_output_and_reflected_guesses_only_as_a_whole_postgres() {
    tier_l_releases(common::Backend::Postgres).await;
}

/// §10.1 (every wait has a deadline), §20.1: a peer that hands the confirming device a reveal
/// proposal and then stays silent with the device's input open cannot hold the device, or the
/// reveal key it generated, past the decision's expiry.
#[cfg(target_os = "linux")]
async fn silent_peer(backend: common::Backend) {
    use rtk_types::*;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let fixture = secret::Fixture::new(backend, &canary).await;
    let (_, proposal) = fixture
        .import_with(&canary, |metadata| {
            metadata["policy"]["reveal"] = "controller".into()
        })
        .await;
    let policy: rtk_secrets::policy::UsePolicy = rtk_codec::from_slice(&proposal.decision).unwrap();
    let mut device = tokio::task::block_in_place(|| secret::RevealDevice::start(&fixture));
    let reveal_key = tokio::task::block_in_place(|| device.reveal_key());
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let decision = rtkd_core::ops::secret::RevealDecision {
        policy,
        recipient: fixture.up.principal,
        reveal_key: rtk_crypto::X25519Public::from_bytes(reveal_key),
    };
    let lapsing = rtk_proto::Proposal {
        id: ProposalId::from_bytes([9; 16]),
        class: rtk_proto::CeremonyClass::SecretReveal,
        principal: fixture.up.principal,
        decision: rtk_codec::to_vec(&decision).unwrap(),
        created_at: now,
        expiry: now.saturating_add(DurationMs::from_secs(3)),
    };
    let (waited, diagnostics) = tokio::task::block_in_place(|| device.lapse(&lapsing));
    assert!(
        waited < std::time::Duration::from_secs(20),
        "the device waited {waited:?} for a decision that lapsed after three seconds"
    );
    assert!(diagnostics.contains("timed-out"), "{diagnostics}");
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_peer_cannot_hold_the_confirming_device_sqlite() {
    silent_peer(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_peer_cannot_hold_the_confirming_device_postgres() {
    silent_peer(common::Backend::Postgres).await;
}

/// §7.11 `reveal: controller`, §12.9, §20.1, §17.5: the creator's separate device generates a
/// reveal key, confirms a reveal made for exactly that key with the controller's reveal grant,
/// and is the only place the value is shown. The custodian seals it to that key, so the endpoint
/// and the API caller relay ciphertext only.
#[cfg(target_os = "linux")]
async fn reveal_on_the_confirming_device(backend: common::Backend) {
    use rtk_proto::{CeremonyChannel, CeremonyDecision};
    use rtk_types::*;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let mut fixture = secret::Fixture::new(backend, &canary).await;
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            metadata["policy"]["reveal"] = "controller".into()
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    // F1: a reveal is a high-risk statement. Under the org default's use threshold of one, one
    // controller key's grant does not reveal at once.
    // The device took both keys over when it was added; here it holds one of them.
    fixture.confirming_device_holds_both_controllers(false);
    let mut device = tokio::task::block_in_place(|| secret::RevealDevice::start(&fixture));
    let reveal_key = tokio::task::block_in_place(|| device.reveal_key());
    let request = SecretRevealRequest {
        handle,
        recipient: fixture.up.principal,
        reveal_key,
    };
    let view = completed(fixture.daemon.call::<ops::SecretReveal>(&request).await);
    let proposal = view.proposal.decode().unwrap();
    let (_, one_key) = tokio::task::block_in_place(|| device.confirm(&proposal));
    assert_eq!(one_key.secret_grants.len(), 1);
    assert_eq!(
        confirm_refusal(&fixture, &one_key).await,
        (
            Outcome::CeremonyRequired,
            Some("controller grant threshold".into())
        ),
        "one key of an org-default set"
    );
    drop(device);
    // §12.9: from now on any use of the controller needs two keys of the set.
    fixture.require_two_controllers().await;
    // An activation granted by one controller key is refused...
    let other = Canary::generate(&mut rand_core::OsRng);
    let (_, pending) = fixture.import(&other).await;
    let one_key = fixture.confirm(&pending).await;
    assert_eq!(
        confirm_refusal(&fixture, &one_key).await,
        (
            Outcome::CeremonyRequired,
            Some("controller grant threshold".into())
        )
    );
    // ...and so is a reveal confirmed with one key's grant, or with none.
    let mut device = tokio::task::block_in_place(|| secret::RevealDevice::start(&fixture));
    let reveal_key = tokio::task::block_in_place(|| device.reveal_key());
    let request = SecretRevealRequest {
        handle,
        recipient: fixture.up.principal,
        reveal_key,
    };
    let view = completed(fixture.daemon.call::<ops::SecretReveal>(&request).await);
    let proposal = view.proposal.decode().unwrap();
    let (_, one_key) = tokio::task::block_in_place(|| device.confirm(&proposal));
    assert_eq!(one_key.secret_grants.len(), 1);
    assert_eq!(
        confirm_refusal(&fixture, &one_key).await,
        (
            Outcome::CeremonyRequired,
            Some("controller grant threshold".into())
        )
    );
    drop(device);
    let digest = rtkd_core::ops::secret::render_reveal(&proposal, fixture.confirming, &[])
        .unwrap()
        .1;
    let ungranted = secret::Fixture::crafted(
        &proposal,
        &fixture.keys.confirming_device,
        fixture.confirming,
        digest,
        CeremonyChannel::SeparateDevice,
        CeremonyDecision::Confirm,
        rtk_env::Clock::now(&rtk_env::SystemClock),
        &[],
    );
    assert_eq!(
        confirm_refusal(&fixture, &ungranted).await,
        (
            Outcome::CeremonyRequired,
            Some("controller grant threshold".into())
        )
    );
    // The confirming device holding both keys of the set meets the threshold.
    fixture.confirming_device_holds_both_controllers(true);
    let mut device = tokio::task::block_in_place(|| secret::RevealDevice::start(&fixture));
    let reveal_key = tokio::task::block_in_place(|| device.reveal_key());
    let request = SecretRevealRequest {
        handle,
        recipient: fixture.up.principal,
        reveal_key,
    };
    let view = completed(fixture.daemon.call::<ops::SecretReveal>(&request).await);
    assert!(
        view.sealed.is_none(),
        "nothing is sealed before the ceremony"
    );
    let proposal = view.proposal.decode().unwrap();
    let (rendered, confirm) = tokio::task::block_in_place(|| device.confirm(&proposal));
    assert!(
        rendered["rendered"]
            .as_str()
            .unwrap()
            .contains("rotate the credential at its source")
    );
    assert_eq!(confirm.secret_grants.len(), 2);
    // A crash after the custodian revealed and before the use-ledger record reached the space:
    // the confirmation retried after a restart finishes that publication, and only that.
    fixture
        .restart(Some("secret.reveal.before_publication=crash"))
        .await;
    let crashed = fixture
        .daemon
        .client
        .call::<ops::Confirm>(&confirm, support::WAIT)
        .await;
    assert!(
        crashed.is_err(),
        "the daemon crashed at the publication boundary: {:?}",
        crashed.map(|response| response.reply)
    );
    assert!(
        String::from_utf8_lossy(&fixture.daemon.process.as_ref().unwrap().stderr())
            .contains("rtk failpoint secret.reveal.before_publication: crash")
    );
    fixture.restart(None).await;
    let endpoint_pid = fixture.daemon.process.as_ref().unwrap().child.id();
    let committed = completed(fixture.daemon.call::<ops::Confirm>(&confirm).await);
    assert!(
        committed.seq.0 > 0,
        "the reveal is in the space's use ledger"
    );
    assert_eq!(
        confirm_refusal(&fixture, &confirm).await,
        (
            Outcome::PolicyDenied,
            Some("reveal already completed".into())
        )
    );
    let view = completed(fixture.daemon.call::<ops::SecretReveal>(&request).await);
    let sealed = view
        .sealed
        .expect("sealed after the ceremony")
        .decode()
        .unwrap();
    assert_eq!(sealed.custodian_key.to_bytes(), reveal_key);
    let trace = completed(
        fixture
            .daemon
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Controller(fixture.up.principal),
                diagram: false,
            })
            .await,
    );
    let detail = trace.detail.unwrap();
    let actions = detail["controller"]["actions"].as_array().unwrap();
    assert_eq!(
        actions.len(),
        1,
        "only the completed reveal, exactly once after restart"
    );
    assert_eq!(actions[0]["signers"].as_array().unwrap().len(), 2);
    assert_eq!(
        actions[0]["action"]["reveal"]["handle"],
        serde_json::json!(handle)
    );
    assert_eq!(actions[0]["sequence"], serde_json::json!(committed.seq));
    secret::scan_endpoint(&scanner, endpoint_pid);
    let shown = tokio::task::block_in_place(|| device.show(&sealed));
    assert!(shown["value"].as_str().unwrap().as_bytes() == canary.value());
    let (runtime, client) = fixture.offline().await;
    let message = runtime
        .endpoint()
        .secret_given(handle)
        .await
        .unwrap()
        .unwrap()
        .message;
    let payload = runtime.endpoint().sealed_secret(message).await.unwrap();
    let record = fixture
        .daemon
        .state
        .path()
        .join("secret-policies")
        .join(format!("{}.rce", handle.to_bare_string()));
    let copies = [
        rtk_codec::to_vec(&payload.envelopes[0]).unwrap(),
        rtk_codec::to_vec(&sealed).unwrap(),
    ];
    let retained = || {
        let bytes = std::fs::read(&record).unwrap();
        copies.each_ref().map(|copy| {
            bytes
                .windows(copy.len())
                .any(|window| window == copy.as_slice())
        })
    };
    assert_eq!(retained(), [true, true]);
    fixture.online(runtime, client).await;
    completed(
        fixture
            .daemon
            .call::<ops::Burn>(&BurnRequest {
                message,
                preserve_for_report: Some(false),
            })
            .await,
    );
    fixture.restart(None).await;
    tokio::time::timeout(support::WAIT, async {
        while retained() != [false, false] {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("both envelopes must be removed");
    fixture.stop().await;
    let mut files = 0;
    scan_files(&scanner, fixture.daemon.state.path(), &mut files);
    scan_files(&scanner, fixture.env.dir.path(), &mut files);
    if let Some(pg) = &fixture.env.pg {
        scan_files(&scanner, pg.cluster.primary().data_dir(), &mut files);
    }
    assert!(
        files > 10,
        "endpoint, custodian, broker and journal stores were scanned"
    );
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_is_revealed_only_on_the_confirming_device_sqlite() {
    reveal_on_the_confirming_device(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_is_revealed_only_on_the_confirming_device_postgres() {
    reveal_on_the_confirming_device(common::Backend::Postgres).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_secret_stops_later_runs_sqlite() {
    revoke_then_run(common::Backend::Sqlite, true).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_revoked_before_its_first_use_is_never_used_sqlite() {
    revoke_then_run(common::Backend::Sqlite, false).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_revoked_before_its_first_use_is_never_used_postgres() {
    revoke_then_run(common::Backend::Postgres, false).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_secret_stops_later_runs_postgres() {
    revoke_then_run(common::Backend::Postgres, true).await;
}

/// One use of the pinned credential through `rtk run`: the daemon's response.
#[cfg(target_os = "linux")]
async fn use_once(
    fixture: &secret::Fixture,
    handle: rtk_types::SecretHandleId,
) -> serde_json::Value {
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    let tool = "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"";
    let arguments = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        tool,
        "tool",
        &pinned,
    ];
    let (_, response) = fixture.daemon.cli(&arguments, None).await;
    response
}
#[cfg(target_os = "linux")]
fn ran(response: &serde_json::Value) -> bool {
    response["reply"]["result"]["exit"] == 0
}

/// §7.11 "Routing a credential-bearing tool", §25 E1: a mount that names an adapter routes the
/// confined tool's own requests through the adapter's closed grammar. The AWS SigV4 re-signer
/// (a built, unreviewed adapter, so reveal-equivalent) signs a modeled S3 request inside custody
/// toward the pinned origin, whose verifier accepts only that signature; the tool sees only the
/// adapter's projection, and a request outside the published model is refused before sending.
#[cfg(target_os = "linux")]
async fn adapter_mount(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let mut fixture = secret::Fixture::with_features(backend, &canary, &["adapter-aws"]).await;
    let endpoint_pid = fixture.daemon.process.as_ref().unwrap().child.id();
    let mut value = format!("{}\n", rtk_testkit::credential_api::S3_ACCESS_KEY).into_bytes();
    value.extend_from_slice(canary.value());
    let origin = fixture.api.origin();
    let (handle, proposal) = fixture
        .import_value(&value, |metadata| {
            metadata["policy"]["contained_uses"] = serde_json::json!([]);
            metadata["policy"]["budget"]["uses"] = 8.into();
            metadata["policy"]["budget"]["slices"][0]["size"] = 8.into();
            metadata["policy"]["bound_uses"] = serde_json::json!([{
                "adapter": "aws-sigv4",
                "operation": "request",
                "parameters": {
                    "region": {"kind": "enumeration", "values": ["us-east-1"]},
                    "service": {"kind": "enumeration", "values": ["s3"]}
                },
                "charged": false,
                "twin": null,
                "destination": {"kind": "origin", "origin": origin, "method": null, "path_prefix": null},
                "rate": {"uses": 10, "per": 60_000}
            }]);
        })
        .await;
    let policy: rtk_secrets::policy::UsePolicy = rtk_codec::from_slice(&proposal.decision).unwrap();
    assert_eq!(policy.uses.len(), 1);
    assert_eq!(policy.uses[0].name, "bound:aws-sigv4:request");
    assert_eq!(
        policy.uses[0].class,
        rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra4),
        "an unreviewed adapter's use stays reveal-equivalent"
    );
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    secret::scan_endpoint(&scanner, endpoint_pid);
    let mount = format!("AWS_SECRET_ACCESS_KEY={handle}@aws-sigv4");
    let run = |tool: &'static str| {
        let mount = mount.clone();
        let origin = origin.clone();
        let fixture = &fixture;
        async move {
            let arguments = [
                "run",
                "--secret",
                &mount,
                "--",
                "/usr/bin/sh",
                "-c",
                tool,
                "tool",
                &origin,
            ];
            fixture.daemon.cli(&arguments, None).await.1
        }
    };
    let response = run("curl --fail --silent --show-error \"$1/examplebucket/test.txt\"").await;
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("adapter-backed run: {response}"));
    assert_eq!(result.exit, Some(0), "tool output: {}", result.output);
    assert!(
        result.output.contains("{\"object\":\"signed\"}"),
        "the tool sees the adapter's projection: {}",
        result.output
    );
    assert_eq!(
        fixture.api.authorized(),
        1,
        "the origin verified the signature"
    );
    assert!(scanner.scan(result.output.as_bytes()).is_empty());
    // The destination reflects the secret-access key reversed; the tool recovers and prints
    // it. Its output reaches the endpoint only with that component scrubbed, while it runs.
    let tool = "curl --fail --silent --show-error \"$1/examplebucket/reflect\" | rev; printf '\\nRECOVERED\\n'; sleep 3";
    let (finished, stopped) = tokio::sync::oneshot::channel();
    let request = async {
        let response = run(tool).await;
        let _ = finished.send(());
        response
    };
    let observer = async {
        tokio::select! {
            _ = stopped => false,
            observed = tokio::time::timeout(support::WAIT, async {
                while fixture.api.authorized() < 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                secret::scan_endpoint(&scanner, endpoint_pid);
            }) => observed.is_ok(),
        }
    };
    let (response, observed) = tokio::join!(request, observer);
    assert!(
        observed,
        "the endpoint was scanned while the tool held the key"
    );
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("reflected-key run: {response}"));
    assert!(
        result.output.contains(&handle.to_string()) && result.output.contains("RECOVERED"),
        "the recovered key comes back as the handle: {}",
        result.output
    );
    assert!(scanner.scan(result.output.as_bytes()).is_empty());
    // Outside the published S3 model: refused before anything is sent.
    let response = run("curl --silent -X PATCH \"$1/examplebucket/test.txt\"").await;
    assert_eq!(
        response["reply"]["outcome"], "secret-use-denied: outside adapter",
        "unmodeled request: {response}"
    );
    assert_eq!(fixture.api.authorized() + fixture.api.refused(), 2);
    secret::scan_endpoint(&scanner, endpoint_pid);
    let space = fixture.up.solo.space;
    fixture.grant_own_rights(space, &["approval:sign"]).await;
    changes_authority_once(&mut fixture, &mount, &origin).await;
    fixture.stop().await;
}

/// §7.11 ORP (b): a bucket policy says who may do what, so each request that sets one waits for a
/// person, who reads it on another device first.
#[cfg(target_os = "linux")]
async fn changes_authority_once(fixture: &mut secret::Fixture, mount: &str, origin: &str) {
    let tool = "curl --fail --silent --show-error -X PUT -H 'Content-Type: application/json' -d '{\"Statement\":\"everybody reads\"}' \"$1/examplebucket?policy=\"";
    let arguments = [
        "run",
        "--secret",
        mount,
        "--",
        "/usr/bin/sh",
        "-c",
        tool,
        "tool",
        origin,
    ];
    let (response, answer) = tokio::join!(
        fixture.daemon.cli(&arguments, None),
        says_yes(fixture, origin, 2)
    );
    assert_eq!(
        response.1["reply"]["result"]["exit"], 0,
        "{} after {answer:?}",
        response.1
    );
    assert_eq!(
        fixture.api.authorized(),
        3,
        "the confirmed request ran once"
    );
    // The same request again is another one: that yes is spent, and nobody says yes to this.
    let response = fixture.daemon.cli(&arguments, None).await.1;
    assert_eq!(response["reply"]["outcome"], "timed-out", "{response}");
    assert_eq!(fixture.api.authorized() + fixture.api.refused(), 3);
    // Its question stays open when the run is over, and the yes that comes then is for the same run
    // made again. That one is cut short after it claimed the request and before anything is sent.
    says_yes(fixture, origin, 3).await;
    fixture.restart(Some("executor.pb1=crash")).await;
    fixture.daemon.run_cli(true, &arguments, None).await;
    fixture.restart(None).await;
    assert_eq!(fixture.api.authorized() + fixture.api.refused(), 3);
    let response = fixture.daemon.cli(&arguments, None).await.1;
    assert_eq!(response["reply"]["result"]["exit"], 0, "{response}");
    assert_eq!(fixture.api.authorized(), 4, "the late yes counted once");
    let response = fixture.daemon.cli(&arguments, None).await.1;
    assert_eq!(response["reply"]["outcome"], "timed-out", "{response}");
    assert_eq!(fixture.api.authorized() + fixture.api.refused(), 4);
}

/// The person reads the one open question on their other device and says yes. Until then `sent` stay
/// the only requests the destination got.
#[cfg(target_os = "linux")]
async fn says_yes(fixture: &secret::Fixture, origin: &str, sent: usize) -> Response<Committed> {
    let page = rtk_api::dto::PageRequest {
        space: Some(fixture.up.solo.space),
        cursor: None,
        limit: 16,
    };
    let until = std::time::Instant::now() + support::WAIT;
    let ask = loop {
        let asks = completed(fixture.daemon.call::<ops::ApprovalList>(&page).await).items;
        if let [ask] = &asks[..] {
            break ask.message;
        }
        assert!(std::time::Instant::now() < until, "the person is asked");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert_eq!(
        fixture.api.authorized(),
        sent,
        "nothing is sent before a yes"
    );
    let ask = rtk_api::dto::MessageRequest { message: ask };
    let proposed = completed(fixture.daemon.call::<ops::ApprovalPropose>(&ask).await);
    let (shown, answer) = fixture.decide(&proposed.proposal.decode().unwrap()).await;
    for told in [
        "Operation: PutBucketPolicy",
        "Request: PUT /examplebucket?policy=",
        "everybody reads",
        origin,
    ] {
        assert!(shown.contains(told), "{told} in {shown}");
    }
    fixture.daemon.call::<ops::Confirm>(&answer).await
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_adapter_mount_signs_only_modeled_requests_in_custody_sqlite() {
    adapter_mount(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_adapter_mount_signs_only_modeled_requests_in_custody_postgres() {
    adapter_mount(common::Backend::Postgres).await;
}

/// §17.3 `compat-hmac` with the daemon as shipped: a person makes a webhook's shared secret with
/// `rtk secret put --webhook-secret`, confirms it on another device and registers with it. The
/// daemon's policy fits the one path of the one sink it names. A user install cannot use it, because
/// its custodian is not apart from the user's agents (§17.5), and says so before the space is asked;
/// `rtkd-core` tests/webhooks.rs goes on from here with a separate custodian.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_webhook_secret_made_with_the_cli_fits_one_sink_and_needs_a_separate_custodian() {
    use rtk_types::Outcome;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let origin = fixture.api.origin();
    let used_as = |adapter: &str, operation: &str, parameters: serde_json::Value| {
        let bound = serde_json::json!([{
            "adapter": adapter,
            "operation": operation,
            "parameters": parameters,
            "charged": false,
            "twin": null,
            "destination": {"kind": "origin", "origin": origin, "method": null, "path_prefix": null},
            "rate": {"uses": 100, "per": 60_000}
        }]);
        move |metadata: &mut serde_json::Value| {
            let policy = &mut metadata["policy"];
            policy["contained_uses"] = serde_json::json!([]);
            policy["budget"] = serde_json::json!({"mode": "none"});
            policy["bound_uses"] = bound;
        }
    };
    let (signing, proposal, shown) = fixture
        .webhook_secret(used_as(
            "webhook-v1",
            "deliver_event",
            serde_json::json!({"path": {"kind": "enumeration", "values": ["/hook"]}}),
        ))
        .await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    let (_, proposal, _) = fixture
        .webhook_secret(used_as("webhook-verify", "verify", serde_json::json!({})))
        .await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );

    let space = fixture.up.solo.space;
    fixture
        .grant_own_rights(space, &["webhook:register:egress", "secret:use"])
        .await;
    for (path, expected) in [
        ("/elsewhere", Outcome::PolicyDenied),
        ("/hook", Outcome::UnsupportedForRecipient),
    ] {
        let response = fixture
            .daemon
            .call::<ops::WebhookRegister>(&WebhookRegisterRequest {
                space,
                kind: WebhookKind::Egress,
                sink_url: Some(format!("{origin}{path}")),
                device: None,
                selector: Some("all".into()),
                expiry: None,
                scope: ExternalEffectScope::Notify,
                stance: WebhookStance::E3AtMostOnce,
                signing: WebhookSigning::CompatHmac,
                operator: Some("Acme Operations".into()),
                infrastructure: Some("Acme Cloud".into()),
                signing_handle: Some(signing),
                include: Vec::new(),
                ingest: None,
                approval: None,
                age_recipient: None,
            })
            .await;
        let Reply::Reported { outcome, .. } = response.reply else {
            panic!("a typed outcome, got {:?}", response.reply)
        };
        assert_eq!(outcome, expected, "{path}");
    }
    // The endpoint that asked for all of this holds the secret nowhere. Only the command that made it
    // showed it, and its output is captured beside the daemon's state.
    let scanner = CanaryScanner::new([Canary::new(shown.into_bytes()).unwrap()]).unwrap();
    let mut files = 0;
    for entry in std::fs::read_dir(fixture.daemon.state.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() && !path.ends_with("captures") {
            scan_files(&scanner, &path, &mut files);
        }
    }
    assert!(files > 0);
    fixture.stop().await;
}

/// §7.11 "Using a secret": the confined tool of `rtk run` sends a typed `secret.use{use,
/// parameters}` for a built non-AWS adapter to its session. The custodian builds and signs a
/// JWT from the typed claims with the imported key; the tool receives only the adapter's
/// projection, the key never reaches the endpoint, and a use outside the creator's grammar is
/// refused with nothing signed. R1: a later typed use in the same run that names the key in a
/// parameter's value or name, spelled with JSON escapes the session decodes, is refused in custody
/// before the gate sees it; the endpoint's memory never holds the key.
#[cfg(target_os = "linux")]
async fn typed_bound_use(backend: common::Backend) {
    use ed25519_dalek::Verifier;
    // An ASCII 32-byte key, so a tool can spell it inside a JSON string.
    let mut random = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
    let seed: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        data_encoding::HEXLOWER
            .encode(&random)
            .into_bytes()
            .try_into()
            .unwrap(),
    );
    let scanner = CanaryScanner::new([Canary::new(seed.to_vec()).unwrap()]).unwrap();
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::with_features(backend, &canary, TYPED_FEATURES).await;
    let endpoint_pid = fixture.daemon.process.as_ref().unwrap().child.id();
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
    let mount = format!("JWT_GATE={handle}@jwt");
    let run = |bodies: Vec<String>| {
        let mount = mount.clone();
        let fixture = &fixture;
        async move {
            let mut arguments = vec![
                "run".to_owned(),
                "--secret".to_owned(),
                mount,
                "--".to_owned(),
                "/usr/bin/sh".to_owned(),
                "-c".to_owned(),
                "curl --fail --silent --show-error --data \"$1\" \"$JWT_GATE\"; shift; for body; do printf '\\n'; curl --silent --data \"$body\" \"$JWT_GATE\"; done".to_owned(),
                "tool".to_owned(),
            ];
            arguments.extend(bodies);
            let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
            fixture.daemon.cli(&arguments, None).await.1
        }
    };
    let use_body = |iss: &str| {
        serde_json::json!({
            "use": "bound:jwt:sign_jwt",
            "parameters": {"iss": iss, "aud": "api.test", "kid": "k1", "sub": "agent-2",
                           "scope": "read", "lifetime_s": 60}
        })
        .to_string()
    };
    let escaped = |text: &str| {
        text.chars()
            .map(|c| format!("\\u{:04x}", u32::from(c)))
            .collect::<String>()
    };
    let key = std::str::from_utf8(&seed[..]).unwrap().to_owned();
    let in_value = use_body("https://issuer.test").replace("agent-2", &escaped(&key));
    let in_name =
        use_body("https://issuer.test").replace("\"scope\"", &format!("\"{}\"", escaped(&key)));
    assert!(!in_value.contains(&key) && !in_name.contains(&key));
    let response = run(vec![use_body("https://issuer.test"), in_value, in_name]).await;
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("typed use run: {response}"));
    assert_eq!(result.exit, Some(0), "tool output: {}", result.output);
    let lines: Vec<&str> = result.output.lines().collect();
    assert_eq!(
        lines[1..],
        ["secret-use-denied", "secret-use-denied"],
        "the escaped key is refused in custody: {}",
        result.output
    );
    let projection: serde_json::Value = serde_json::from_str(lines[0])
        .unwrap_or_else(|_| panic!("the tool sees the adapter's projection: {}", result.output));
    let token = projection["token"].as_str().unwrap();
    let parts: Vec<_> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "{token}");
    let decode = |part: &str| {
        data_encoding::BASE64URL_NOPAD
            .decode(part.as_bytes())
            .unwrap()
    };
    let signature = ed25519_dalek::Signature::from_slice(&decode(parts[2])).unwrap();
    ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
        .expect("signed with the imported key");
    let claims: serde_json::Value = serde_json::from_slice(&decode(parts[1])).unwrap();
    assert_eq!(
        (
            &claims["iss"],
            &claims["aud"],
            &claims["sub"],
            &claims["scope"]
        ),
        (
            &serde_json::json!("https://issuer.test"),
            &serde_json::json!("api.test"),
            &serde_json::json!("agent-2"),
            &serde_json::json!("read")
        )
    );
    assert!(scanner.scan(result.output.as_bytes()).is_empty());
    secret::scan_endpoint(&scanner, endpoint_pid);
    // An issuer the creator did not pin is outside the adapter: refused, nothing signed.
    let response = run(vec![use_body("https://other.test")]).await;
    assert_eq!(
        response["reply"]["outcome"], "secret-use-denied: outside adapter",
        "forged issuer: {response}"
    );
    secret::scan_endpoint(&scanner, endpoint_pid);
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typed_bound_use_signs_in_custody_sqlite() {
    typed_bound_use(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typed_bound_use_signs_in_custody_postgres() {
    typed_bound_use(common::Backend::Postgres).await;
}

/// §7.11, §25 E1: a person stores an SSH key and lets an agent run commands of its choice on one
/// host. They are told first that this is authority over the host, the agent's tool gets the output
/// and never the key, and another account or no pinned host key is refused.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_runs_a_command_of_its_choice_over_ssh_without_the_key() {
    let mut half = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut half);
    let seed: [u8; 32] = data_encoding::HEXLOWER
        .encode(&half)
        .into_bytes()
        .try_into()
        .unwrap();
    let scanner = CanaryScanner::new([Canary::new(seed.to_vec()).unwrap()]).unwrap();
    let host = ssh_host::SshHost::start("deploy", seed, "42% used by ").await;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture =
        secret::Fixture::with_features(common::Backend::Sqlite, &canary, &["adapter-ssh"]).await;
    let file = fixture.daemon.state.path().join("custodian-network.rce");
    let mut network: rtkd_core::custody::NetworkProvision =
        rtk_codec::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    network
        .destinations
        .push(rtkd_core::custody::PinnedDestination {
            origin: host.origin(),
            addresses: vec!["127.0.0.1".parse().unwrap()],
            spki: [0; 32],
        });
    std::fs::write(&file, rtk_codec::to_vec(&network).unwrap()).unwrap();
    fixture.restart(None).await;
    let one = |value: &str| serde_json::json!({"kind": "enumeration", "values": [value]});
    let shell = |metadata: &mut serde_json::Value, pin: Option<&str>| {
        metadata["kind"] = "ssh-key".into();
        metadata["policy"]["contained_uses"] = serde_json::json!([]);
        metadata["policy"]["bound_uses"] = serde_json::json!([{
            "adapter": "ssh",
            "operation": "host_exec",
            "parameters": {
                "username": one("deploy"),
                "command": {"kind": "text", "max_bytes": 256},
            },
            "charged": false,
            "twin": null,
            "destination": {"kind": "origin", "origin": host.origin()},
            "rate": {"uses": 10, "per": 60_000},
        }]);
        if let Some(pin) = pin {
            metadata["policy"]["bound_uses"][0]["parameters"]["identity_pin"] = one(pin);
        }
    };
    let (_, unpinned) = fixture
        .submit(&seed, |metadata| shell(metadata, None))
        .await;
    assert_eq!(unpinned["reply"]["outcome"], "policy-denied", "{unpinned}");

    let (handle, proposal) = fixture
        .import_value(&seed, |metadata| shell(metadata, Some(host.pin())))
        .await;
    let grants = fixture.grants(&proposal);
    let (shown, _) = rtkd_core::ops::secret::render_activation(&proposal, &grants).unwrap();
    assert!(shown.contains("host authority"), "{shown}");
    let mount = format!("HOST={handle}@ssh");
    let run = async |account: &str, command: &str| {
        let body = serde_json::json!({
            "use": "bound:ssh:host_exec",
            "parameters": {"username": account, "command": command},
        })
        .to_string();
        let tool = "curl --fail --silent --show-error --data \"$1\" \"$HOST\"";
        let arguments = [
            "run",
            "--secret",
            &mount,
            "--",
            "/usr/bin/sh",
            "-c",
            tool,
            "tool",
            &body,
        ];
        fixture.daemon.cli(&arguments, None).await.1
    };
    let command = "df -h /srv | tail -n 1";
    let early = run("deploy", command).await;
    assert_eq!(early["reply"]["outcome"], "ceremony-required", "{early}");
    assert!(host.ran().is_empty(), "nothing runs before the grant");

    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let response = run("deploy", command).await;
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("SSH run: {response}"));
    let projection: serde_json::Value = serde_json::from_str(&result.output)
        .unwrap_or_else(|_| panic!("the adapter's projection: {}", result.output));
    assert_eq!(projection["status"], 0);
    assert_eq!(
        data_encoding::BASE64
            .decode(projection["stdout_base64"].as_str().unwrap().as_bytes())
            .unwrap(),
        b"42% used by [sealed credential]"
    );
    assert_eq!(host.ran(), [command]);
    let other = run("root", command).await;
    assert_eq!(
        other["reply"]["outcome"], "secret-use-denied: outside adapter",
        "{other}"
    );
    assert_eq!(host.ran(), [command], "another account reaches no host");

    // §7.11 "Custodian-side unwrap": the same key out of a file under a passphrase. A wrong one
    // opens nothing. With the right one the key works like the first, and the policy that asks for
    // a strong key accepts it although a person chose the passphrase.
    let wrapped = {
        let pair = ssh_key::private::Ed25519Keypair::from_seed(&seed);
        ssh_key::PrivateKey::from(pair)
            .encrypt(&mut rand_core::OsRng as &mut dyn rtk_crypto::Rng, "horse")
            .unwrap()
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
    };
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("id_ed25519");
    std::fs::write(&key_file, wrapped.as_bytes()).unwrap();
    let metadata = fixture.metadata(wrapped.len(), |metadata| shell(metadata, Some(host.pin())));
    let put = async |passphrase: &str| {
        let arguments = [
            "secret",
            "put",
            "--metadata",
            &metadata.to_string(),
            "--value-file",
            key_file.to_str().unwrap(),
            "--passphrase",
        ];
        fixture
            .daemon
            .cli(&arguments, Some(format!("{passphrase}\n").as_bytes()))
            .await
            .1
    };
    let refused = put("donkey").await;
    assert_eq!(refused["reply"]["outcome"], "decrypt-failed", "{refused}");
    let imported = put("horse").await;
    assert_eq!(
        imported["reply"]["outcome"], "imported, pending-activation",
        "{imported}"
    );
    let (handle, proposal) = fixture.proposal(&imported).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let body = serde_json::json!({
        "use": "bound:ssh:host_exec",
        "parameters": {"username": "deploy", "command": command},
    })
    .to_string();
    let response = fixture
        .daemon
        .cli(
            &[
                "run",
                "--secret",
                &format!("HOST={handle}@ssh"),
                "--",
                "/usr/bin/sh",
                "-c",
                "curl --fail --silent --show-error --data \"$1\" \"$HOST\"",
                "tool",
                &body,
            ],
            None,
        )
        .await
        .1;
    assert_eq!(response["reply"]["result"]["exit"], 0, "{response}");
    assert_eq!(host.ran(), [command, command]);
    assert!(scanner.scan(result.output.as_bytes()).is_empty());
    secret::scan_endpoint(
        &scanner,
        fixture.daemon.process.as_ref().unwrap().child.id(),
    );
    fixture.stop().await;
}

/// A creator policy allowing one typed JWT signing use of a signing key, to an executable.
#[cfg(target_os = "linux")]
fn jwt_signing(metadata: &mut serde_json::Value) {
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
}

/// One `rtk run` whose confined tool asks the custodian to sign a JWT with `handle`: the
/// signed input and the signature the tool received.
#[cfg(target_os = "linux")]
async fn sign_jwt(
    fixture: &secret::Fixture,
    handle: rtk_types::SecretHandleId,
) -> (String, ed25519_dalek::Signature) {
    let body = serde_json::json!({
        "use": "bound:jwt:sign_jwt",
        "parameters": {"iss": "https://issuer.test", "aud": "api.test", "kid": "k1",
                       "sub": "agent-2", "scope": "read", "lifetime_s": 60}
    })
    .to_string();
    let mount = format!("JWT_GATE={handle}@jwt");
    let (_, response) = fixture
        .daemon
        .cli(
            &[
                "run",
                "--secret",
                &mount,
                "--",
                "/usr/bin/sh",
                "-c",
                "curl --fail --silent --show-error --data \"$1\" \"$JWT_GATE\"",
                "tool",
                &body,
            ],
            None,
        )
        .await;
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("typed use of {handle}: {response}"));
    assert_eq!(result.exit, Some(0), "tool output: {}", result.output);
    let projection: serde_json::Value = serde_json::from_str(result.output.trim())
        .unwrap_or_else(|_| panic!("the tool sees the adapter's projection: {}", result.output));
    let token = projection["token"].as_str().unwrap();
    let parts: Vec<_> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "{token}");
    let signature = ed25519_dalek::Signature::from_slice(
        &data_encoding::BASE64URL_NOPAD
            .decode(parts[2].as_bytes())
            .unwrap(),
    )
    .unwrap();
    (format!("{}.{}", parts[0], parts[1]), signature)
}

/// The public key `secret.get` shows for a generated signing key.
#[cfg(target_os = "linux")]
async fn public_key(
    fixture: &secret::Fixture,
    handle: rtk_types::SecretHandleId,
) -> ed25519_dalek::VerifyingKey {
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await,
    );
    assert!(
        view.handle
            .decode()
            .unwrap()
            .labels()
            .iter()
            .any(|label| label.contains("creation path generate")),
        "the handle records how the value was created"
    );
    let public: [u8; 32] = data_encoding::HEXLOWER
        .decode(
            view.public_key
                .expect("the generated key's public part")
                .as_bytes(),
        )
        .unwrap()
        .try_into()
        .unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&public).unwrap()
}

/// §7.11 "generate": the custodian creates an Ed25519 signing key once the creator's confirming
/// device has activated its policy; nothing but the public key leaves custody. The key's JWT use
/// is through an adapter without a recorded review, admitted only as a pass-through use whose
/// controller grant the activation ceremony signs (§7.11, §20.1), so the put waits for it, and
/// the key does not exist until then. A typed JWT use signs with the key, and the signature
/// verifies under the exported public key. A generator that cannot create the secret's kind is
/// refused before anything is proposed.
#[cfg(target_os = "linux")]
async fn generated_key(backend: common::Backend) {
    use ed25519_dalek::Verifier;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::with_features(backend, &canary, TYPED_FEATURES).await;
    // A token generator cannot create a signing key: nothing is proposed for metadata that is
    // otherwise exactly what the signing key below is generated with.
    let metadata = fixture.metadata(0, |metadata| {
        metadata["origin"] = "generate".into();
        metadata["declared_entropy_bits"] = serde_json::Value::Null;
        jwt_signing(metadata);
    });
    let refused = fixture
        .daemon
        .call::<ops::SecretPut>(&SecretPutRequest {
            mint: None,
            source: Default::default(),
            metadata: serde_json::from_value(metadata).unwrap(),
            generate: Some(SecretGenerateInput::Token { bytes: 32 }),
            exchange: None,
            rotates: None,
        })
        .await;
    assert!(
        matches!(
            refused.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::PolicyDenied,
                proposal_id: None,
                ..
            }
        ),
        "a token generated for a signing key: {:?}",
        refused.reply
    );
    // §7.11 "Adapter domain": what this key signs for one purpose would pass for another. The same
    // policy with the first use alone is accepted below.
    let metadata = fixture.metadata(0, |metadata| {
        metadata["origin"] = "generate".into();
        metadata["declared_entropy_bits"] = serde_json::Value::Null;
        jwt_signing(metadata);
        let uses = metadata["policy"]["bound_uses"].as_array_mut().unwrap();
        let mut second = uses[0].clone();
        second["adapter"] = "sshsig".into();
        second["operation"] = "sign".into();
        second["parameters"] =
            serde_json::json!({"namespace": {"kind": "enumeration", "values": ["file"]}});
        uses.push(second);
    });
    let request = serde_json::json!({
        "metadata": metadata, "generate": {"kind": "ed25519-signing-key"},
    });
    let (status, refused) = fixture
        .daemon
        .cli(&["secret", "put", "--metadata", &request.to_string()], None)
        .await;
    assert!(!status.success());
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    let (handle, proposal) = fixture
        .generate(
            serde_json::json!({"kind": "ed25519-signing-key"}),
            None,
            jwt_signing,
        )
        .await;
    let proposal = proposal.expect_err("a pass-through use's grant needs the ceremony");
    // Until its activation the key does not exist: there is no such handle.
    let missing = fixture
        .daemon
        .call::<ops::SecretGet>(&SecretRequest { handle })
        .await;
    assert!(
        matches!(
            missing.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::NotFound,
                ..
            }
        ),
        "before activation: {:?}",
        missing.reply
    );
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let public = public_key(&fixture, handle).await;
    let (signed, signature) = sign_jwt(&fixture, handle).await;
    public
        .verify(signed.as_bytes(), &signature)
        .expect("signed in custody with the generated key");
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_generated_key_signs_in_custody_and_exports_only_its_public_part_sqlite() {
    generated_key(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_generated_key_signs_in_custody_and_exports_only_its_public_part_postgres() {
    generated_key(common::Backend::Postgres).await;
}

#[cfg(target_os = "linux")]
async fn use_import(fixture: &secret::Fixture, handle: rtk_types::SecretHandleId) {
    let origin = fixture.api.origin();
    let mount = format!("CREDENTIAL={handle}@{origin}");
    let (status, response) = fixture.daemon.cli(&[
        "run", "--secret", &mount, "--", "/usr/bin/sh", "-c",
        r#"curl --fail --silent -H "Authorization: Bearer $CREDENTIAL" "$1/resource" >/dev/null"#,
        "tool", &origin,
    ], None).await;
    assert!(status.success());
    assert_eq!(response["reply"]["result"]["exit"], 0);
    assert_eq!(fixture.api.authorized(), 1);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lapsed_local_upload_does_not_block_the_next_rotation() {
    use rtk_env::{Clock, SystemClock};
    let replacement = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &replacement).await;
    let (handle, proposal) = fixture
        .import(&Canary::generate(&mut rand_core::OsRng))
        .await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );

    for lapse in [true, false] {
        let abandoned = Canary::generate(&mut rand_core::OsRng);
        let value = if lapse {
            abandoned.value()
        } else {
            replacement.value()
        };
        let metadata = fixture.metadata(value.len(), |metadata| {
            if lapse {
                metadata["policy"]["expiry"] = serde_json::json!(
                    SystemClock
                        .now()
                        .saturating_add(rtk_types::DurationMs::from_secs(8))
                );
            }
        });
        let request = serde_json::json!({"metadata":metadata, "rotates":handle});
        let (_, answer) = fixture
            .daemon
            .cli(
                &["secret", "put", "--metadata", &request.to_string()],
                Some(value),
            )
            .await;
        assert_eq!(answer["reply"]["outcome"], "imported, pending-activation");
        let (same, proposal) = fixture.proposal(&answer).await;
        assert_eq!(same, handle);
        if lapse {
            let wait = proposal.expiry.saturating_since(SystemClock.now());
            tokio::time::sleep(std::time::Duration::from_millis(wait.as_millis() + 1)).await;
            fixture.restart(None).await;
        } else {
            let committed = completed(
                fixture
                    .daemon
                    .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
                    .await,
            );
            assert_eq!(committed.generation, rtk_types::Generation(3));
        }
    }
    use_import(&fixture, handle).await;
    fixture.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn import_confirmation_resumes_on_both_sides_of_sealing() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    let confirm = fixture.confirm(&proposal).await;
    fixture
        .restart(Some("custodian.ingest.after_activation=error"))
        .await;
    assert_eq!(
        confirm_refusal(&fixture, &confirm).await.0,
        rtk_types::Outcome::Failed
    );
    fixture.restart(Some("secret.before_install=crash")).await;
    assert!(
        fixture
            .daemon
            .client
            .call::<ops::Confirm>(&confirm, support::WAIT)
            .await
            .is_err()
    );
    assert!(
        String::from_utf8_lossy(&fixture.daemon.process.as_ref().unwrap().stderr())
            .contains("rtk failpoint secret.before_install: crash")
    );
    fixture.restart(None).await;
    let committed = completed(fixture.daemon.call::<ops::Confirm>(&confirm).await);
    assert_eq!(committed.generation, rtk_types::Generation(1));
    fixture.restart(None).await;
    use_import(&fixture, handle).await;
    let (runtime, client) = fixture.offline().await;
    let mut published = Vec::new();
    for entry in runtime
        .endpoint()
        .history(fixture.up.solo.space)
        .await
        .unwrap()
    {
        if let Ok(payload) = runtime.endpoint().sealed_secret(entry.message).await
            && payload.handle.id() == handle
        {
            published.push(entry.message.seq);
        }
    }
    assert_eq!(published, [committed.seq]);
    client.stop().await.unwrap();
    fixture.stop().await;
}

/// §7.11 "rotate": a new value under the same handle ID, with the next policy generation;
/// custodians use the newest generation they hold. While the rotation waits for its activation
/// the active generation keeps signing; once activated, the same handle signs with the new key,
/// shows the new public part and the new generation's policy before its first use, and nothing
/// signs with the old key again. Only the creator's active secret rotates.
#[cfg(target_os = "linux")]
async fn rotated_key(backend: common::Backend, interrupt: bool) {
    use ed25519_dalek::Verifier;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let carry = matches!(backend, common::Backend::Sqlite);
    let mut fixture = secret::Fixture::with_features(backend, &canary, TYPED_FEATURES).await;
    let key = serde_json::json!({"kind": "ed25519-signing-key"});
    let (handle, proposal) = fixture.generate(key.clone(), None, jwt_signing).await;
    let proposal = proposal.expect_err("the JWT use's grant needs the ceremony");
    // A secret that is not active yet has nothing to rotate.
    let golden: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut metadata = golden["secret.put"]["metadata"].clone();
    metadata["space"] = serde_json::json!(fixture.up.solo.space);
    metadata["recipients"] = serde_json::json!([fixture.up.principal]);
    metadata["origin"] = "generate".into();
    metadata["value_len"] = 0.into();
    jwt_signing(&mut metadata);
    let early = fixture
        .daemon
        .call::<ops::SecretPut>(&SecretPutRequest {
            mint: None,
            source: Default::default(),
            metadata: serde_json::from_value(metadata).unwrap(),
            generate: Some(SecretGenerateInput::Ed25519SigningKey {}),
            exchange: None,
            rotates: Some(handle),
        })
        .await;
    assert!(
        matches!(
            early.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::PolicyDenied,
                proposal_id: None,
                ..
            }
        ),
        "a rotation of an inactive secret: {:?}",
        early.reply
    );
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    let first = public_key(&fixture, handle).await;
    let (signed, signature) = sign_jwt(&fixture, handle).await;
    first.verify(signed.as_bytes(), &signature).unwrap();
    let (rotated, rotation) = fixture
        .generate(key, Some(handle), |metadata| {
            jwt_signing(metadata);
            metadata["display_name"] = "rotated active policy".into();
        })
        .await;
    assert_eq!(rotated, handle, "a rotation keeps the handle ID");
    let rotation = rotation.expect_err("the rotated JWT use's grant needs the ceremony");
    let (rotated_policy, _) =
        rtkd_core::ops::secret::activation_decision(&rotation.decision).unwrap();
    assert_eq!(rotated_policy.generation, rtk_types::Generation(2));
    // While that rotation waits for its activation, another is refused and names it, rather
    // than silently replacing it.
    let second = fixture.metadata(0, |metadata| {
        metadata["origin"] = "generate".into();
        metadata["declared_entropy_bits"] = serde_json::Value::Null;
        jwt_signing(metadata);
        metadata["display_name"] = "a second rotation".into();
    });
    let second_rotation = fixture
        .daemon
        .call::<ops::SecretPut>(&SecretPutRequest {
            mint: None,
            source: Default::default(),
            metadata: serde_json::from_value(second).unwrap(),
            generate: Some(SecretGenerateInput::Ed25519SigningKey {}),
            exchange: None,
            rotates: Some(handle),
        })
        .await;
    assert!(
        matches!(
            &second_rotation.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::CeremonyRequired,
                proposal_id: Some(pending),
                ..
            } if *pending == rotation.id
        ),
        "a second rotation while one is pending: {:?}",
        second_rotation.reply
    );
    // The active generation stays in use until the rotation is activated.
    let (signed, signature) = sign_jwt(&fixture, handle).await;
    first
        .verify(signed.as_bytes(), &signature)
        .expect("the active generation signs while the rotation waits");
    assert_eq!(public_key(&fixture, handle).await, first);
    if interrupt {
        let confirm = fixture.confirm(&rotation).await;
        fixture.restart(Some("secret.before_install=crash")).await;
        assert!(
            fixture
                .daemon
                .client
                .call::<ops::Confirm>(&confirm, support::WAIT)
                .await
                .is_err()
        );
        assert!(
            String::from_utf8_lossy(&fixture.daemon.process.as_ref().unwrap().stderr())
                .contains("rtk failpoint secret.before_install: crash")
        );
        fixture.restart(None).await;
        assert_eq!(public_key(&fixture, handle).await, first);
        let view = completed(
            fixture
                .daemon
                .call::<ops::SecretGet>(&SecretRequest { handle })
                .await,
        );
        assert_eq!(
            view.handle.decode().unwrap().display_name(),
            "pinned e2e credential"
        );
        fixture.stop().await;
        return;
    }
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&rotation).await)
            .await,
    );
    let second = public_key(&fixture, handle).await;
    assert_ne!(second, first, "the rotation generated a new key");
    // Before the new generation's first use, the panel shows that generation's policy beside
    // its public key (§7.11 "rotate"), not the generation the custodian used last.
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await,
    );
    assert_eq!(
        view.handle.decode().unwrap().display_name(),
        "rotated active policy"
    );
    // List still reads the old generation from custody until the next use.
    // It must pair the new public key with the same policy as get.
    let listed = completed(
        fixture
            .daemon
            .call::<ops::SecretList>(&PageRequest {
                space: Some(fixture.up.solo.space),
                cursor: None,
                limit: 10,
            })
            .await,
    );
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].public_key, view.public_key);
    assert_eq!(
        listed.items[0].handle.decode().unwrap().display_name(),
        "rotated active policy"
    );
    let (signed, signature) = sign_jwt(&fixture, handle).await;
    second
        .verify(signed.as_bytes(), &signature)
        .expect("the newest generation signs");
    assert!(
        first.verify(signed.as_bytes(), &signature).is_err(),
        "the old key never signs again"
    );
    for restart in [false, true] {
        if restart {
            fixture.restart(None).await;
        }
        let view = completed(
            fixture
                .daemon
                .call::<ops::SecretGet>(&SecretRequest { handle })
                .await,
        );
        assert_eq!(
            view.handle.decode().unwrap().display_name(),
            "rotated active policy"
        );
        assert_eq!(public_key(&fixture, handle).await, second);
    }
    let mut audit = rtk_secrets::budget::SpendAudit::default();
    let mut spends = Vec::new();
    for entry in fixture.ledger(handle).await {
        if let Some(stamp @ rtk_secrets::budget::SpendStamp::Partitioned { ordinal, .. }) =
            entry.stamp
        {
            let scope = entry.scope.unwrap();
            assert_eq!(scope.space, fixture.up.solo.space);
            assert_eq!(scope.principal, fixture.up.principal);
            audit
                .observe(stamp)
                .expect("fresh counts never repeat a spend");
            spends.push((scope.generation.0, ordinal, stamp));
        }
    }
    assert_eq!(
        spends.iter().map(|&(g, n, _)| (g, n)).collect::<Vec<_>>(),
        [(1, 1), (1, 2), (2, 1)]
    );
    assert!(audit.observe(spends[2].2).is_err());
    assert!(audit.contradicted());

    // The exception for the third live key is a decision about this slot.
    let (_, third) = fixture
        .generate(
            serde_json::json!({"kind":"ed25519-signing-key"}),
            Some(handle),
            |metadata| {
                jwt_signing(metadata);
                if carry {
                    metadata["policy"]["budget"] = serde_json::json!({"mode":"carry"});
                }
                metadata["policy"]["acknowledgments"]
                    .as_array_mut()
                    .unwrap()
                    .push("accept-unevidenced-recovery".into());
            },
        )
        .await;
    let third = third.expect_err("the creator must see the recovery sum");
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&third).await)
            .await,
    );
    assert_ne!(public_key(&fixture, handle).await, second);
    let _ = sign_jwt(&fixture, handle).await;
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await,
    );
    assert_eq!(
        view.handle.decode().unwrap().budget_remaining(),
        Some(if carry { 0 } else { 1 }),
        "only a carried slice also counts the v2 use"
    );
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_keeps_the_handle_and_uses_the_newest_generation_sqlite() {
    rotated_key(common::Backend::Sqlite, false).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_rotation_still_shows_the_old_key_and_policy() {
    rotated_key(common::Backend::Sqlite, true).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotation_keeps_the_handle_and_uses_the_newest_generation_postgres() {
    rotated_key(common::Backend::Postgres, false).await;
}

/// §4.5: `rtk custodian rotate` replaces the key every held secret is sealed to. The custodian is
/// killed while it rotates; asked again for the same replacement it finishes exactly one, and the
/// secret signs on with the key and the policy it had.
#[cfg(target_os = "linux")]
async fn rotated_custodian(backend: common::Backend) {
    use ed25519_dalek::Verifier;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::with_features(backend, &canary, TYPED_FEATURES).await;
    let key = serde_json::json!({"kind": "ed25519-signing-key"});
    // One use before the rotation, one after it, one after another start.
    let (handle, proposal) = fixture
        .generate(key, None, |metadata| {
            jwt_signing(metadata);
            metadata["policy"]["budget"]["uses"] = 3.into();
            metadata["policy"]["budget"]["slices"][0]["size"] = 3.into();
        })
        .await;
    let proposal = proposal.expect_err("the JWT use's grant needs the ceremony");
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    let public = public_key(&fixture, handle).await;
    let signs = async |fixture: &secret::Fixture| {
        let (signed, signature) = sign_jwt(fixture, handle).await;
        public.verify(signed.as_bytes(), &signature).unwrap();
    };
    signs(&fixture).await;
    let (_, before) = fixture.daemon.cli(&["custodian", "get"], None).await;
    let before = before["reply"]["result"].clone();
    let first = before["key"].as_str().unwrap().to_owned();
    assert_eq!(before["earlier"], serde_json::json!([]));

    let daemon = fixture.daemon.process.as_ref().unwrap().child.id();
    let replace = serde_json::json!({ "replace": first }).to_string();
    let rotate = ["custodian", "rotate", "--args", &replace];
    let (_, _) = tokio::join!(fixture.daemon.cli(&rotate, None), async {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        nix::sys::signal::kill(custodian_child(daemon), nix::sys::signal::Signal::SIGKILL).unwrap();
    });
    fixture.restart(None).await;
    let (_, rotated) = fixture.daemon.cli(&rotate, None).await;
    assert_eq!(rotated["reply"]["status"], "completed", "{rotated}");
    let rotated = rotated["reply"]["result"].clone();
    assert_ne!(rotated["key"], before["key"]);
    assert_eq!(rotated["earlier"], serde_json::json!([first]));
    assert_eq!(rotated["statement_key"], before["statement_key"]);
    signs(&fixture).await;
    assert_eq!(public_key(&fixture, handle).await, public);

    // It holds over a restart, and only a key this custodian had can be replaced.
    fixture.restart(None).await;
    let (_, after) = fixture.daemon.cli(&["custodian", "get"], None).await;
    assert_eq!(after["reply"]["result"]["key"], rotated["key"]);
    signs(&fixture).await;
    // The rotation neither gave a use back nor took one.
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await,
    );
    assert_eq!(view.handle.decode().unwrap().budget_remaining(), Some(0));
    let (_, unknown) = fixture
        .daemon
        .cli(
            &[
                "custodian",
                "rotate",
                "--args",
                &serde_json::json!({ "replace": "ab".repeat(32) }).to_string(),
            ],
            None,
        )
        .await;
    assert_eq!(unknown["reply"]["outcome"], "not-found", "{unknown}");
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_custodian_key_keeps_its_secrets_in_use_sqlite() {
    rotated_custodian(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_custodian_key_keeps_its_secrets_in_use_postgres() {
    rotated_custodian(common::Backend::Postgres).await;
}

/// §4.5, §7.11: a rotation of the custodian's key keeps every secret its creator holds, also one
/// that was activated and not used yet, whose envelope only the endpoint has.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_custodian_key_keeps_a_secret_that_was_never_used() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let state = fixture.daemon.state.path();
    let token =
        rtk_ipc::BearerToken::from_authorization(fixture.daemon.authorization.clone()).unwrap();
    let mut agents = Vec::new();
    for name in ["first", "second"] {
        let agent = rtkd_core::api::named_local_agent(
            &state.join("api/rtkd.sock"),
            rtk_ipc::current_user_id(),
            &token,
            name,
            true,
            None,
        )
        .await
        .unwrap();
        agents.push((
            agent.principal,
            rtkd_core::api::agent_directory(state, name).unwrap(),
        ));
    }
    // Place the only sealed copy in the first agent's directory. The second
    // agent must block rotation while its records cannot be enumerated.
    let records = state.join("secret-policies");
    let other = agents[0].1.join("secret-policies");
    let broken = agents[1].1.join("secret-policies");
    std::fs::rename(&records, &other).unwrap();
    std::fs::write(&broken, []).unwrap();
    let (_, refused) = fixture.daemon.cli(&["custodian", "rotate"], None).await;
    assert_ne!(refused["reply"]["status"], "completed", "{refused}");
    assert!(
        refused.to_string().contains(&agents[1].0.to_string()),
        "{refused}"
    );
    std::fs::remove_file(broken).unwrap();
    let (_, rotated) = fixture.daemon.cli(&["custodian", "rotate"], None).await;
    assert_eq!(rotated["reply"]["status"], "completed", "{rotated}");
    std::fs::rename(other, records).unwrap();
    fixture.restart(None).await;
    let used = use_once(&fixture, handle).await;
    assert!(ran(&used), "{used}");
    fixture.stop().await;
}

/// §7.11 "exchange", §10.6: the authorization code goes from the CLI straight to the custodian,
/// and nothing is redeemed until the creator's confirming device activates the secret. Then the
/// endpoint journals the E3 creation and the custodian redeems the code once; the credential the
/// issuer returns is used at its pinned destination and never reaches the endpoint. Confirming
/// again redeems nothing.
#[cfg(target_os = "linux")]
async fn exchanged_credential(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let mut fixture = secret::Fixture::new(backend, &canary).await;
    let (handle, proposal) = fixture
        .exchange(rtk_testkit::credential_api::AUTHORIZATION_CODE.as_bytes())
        .await;
    assert_eq!(
        fixture.api.redeemed(),
        0,
        "nothing is redeemed before the activation"
    );
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    assert_eq!(fixture.api.redeemed(), 1, "the code is redeemed once");
    let again = fixture.daemon.call::<ops::Confirm>(&confirmation).await;
    assert!(
        matches!(again.reply, Reply::Reported { .. }),
        "a second confirmation: {:?}",
        again.reply
    );
    assert_eq!(fixture.api.redeemed(), 1, "and never again");
    let response = use_once(&fixture, handle).await;
    assert!(
        ran(&response),
        "a use of the exchanged credential: {response}"
    );
    assert_eq!(fixture.api.authorized(), 1);
    secret::scan_endpoint(
        &scanner,
        fixture.daemon.process.as_ref().unwrap().child.id(),
    );
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exchange_redeems_its_code_once_in_custody_after_activation_sqlite() {
    exchanged_credential(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exchange_redeems_its_code_once_in_custody_after_activation_postgres() {
    exchanged_credential(common::Backend::Postgres).await;
}

/// What the daemon's reconciliation inbox lists.
#[cfg(target_os = "linux")]
async fn unknown_effects(daemon: &Daemon) -> Vec<rtk_labels::ux::UnknownEffect> {
    let answer = completed(
        daemon
            .call::<ops::SecurityAnswer>(&rtk_api::dto::SecurityQuestion::OutcomeUnknown {
                space: None,
            })
            .await,
    );
    match answer.answer() {
        rtk_labels::TypedAnswer::OutcomeUnknown(inbox) => inbox.effects.clone(),
        other => panic!("the reconciliation inbox: {other:?}"),
    }
}

/// Wait until the daemon has settled every unknown outcome by itself. It looks every twenty
/// seconds and asks again after thirty at first.
#[cfg(target_os = "linux")]
async fn settled(daemon: &Daemon) {
    tokio::time::timeout(std::time::Duration::from_secs(150), async {
        while !unknown_effects(daemon).await.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the reconciler settles what the custodian or the issuer knows");
}

/// §10.6, the secret creation row, through the shipped programs. The daemon dies when the
/// credential is in custody and before it recorded that. After its restart it asks the custodian by
/// the exchange's own key and finishes the secret the person had activated. The code is redeemed
/// once.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exchange_whose_answer_was_lost_is_finished_from_custody_after_a_restart() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    fixture.restart(Some("executor.pb3=crash")).await;
    let (handle, proposal) = fixture
        .exchange(rtk_testkit::credential_api::AUTHORIZATION_CODE.as_bytes())
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    let crashed = fixture
        .daemon
        .client
        .call::<ops::Confirm>(&confirmation, support::WAIT)
        .await;
    assert!(
        crashed.is_err(),
        "the daemon died with the answer: {:?}",
        crashed.map(|response| response.reply)
    );
    assert_eq!(fixture.api.redeemed(), 1);
    fixture.restart(Some("secret.exchange.recover=error")).await;
    let open = unknown_effects(&fixture.daemon).await;
    assert_eq!(open.len(), 1);
    let (space, request) = (open[0].space, open[0].request);
    // The only copy left is the exchange answer under its external key.
    let (_, rotated) = fixture.daemon.cli(&["custodian", "rotate"], None).await;
    assert_eq!(rotated["reply"]["status"], "completed", "{rotated}");
    fixture.restart(None).await;
    settled(&fixture.daemon).await;
    // Installing follows the settlement in the same pass.
    let response = tokio::time::timeout(support::WAIT, async {
        loop {
            let response = use_once(&fixture, handle).await;
            if ran(&response) {
                return response;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the secret works without another activation");
    assert!(ran(&response));
    assert_eq!(fixture.api.redeemed(), 1, "and nothing was redeemed again");
    let (runtime, client) = fixture.offline().await;
    let runner = rtk_sdk::EffectRunner::new(runtime.endpoint().clone());
    assert_eq!(
        runner.standing(space, request).await.unwrap(),
        rtk_sdk::EffectStanding::Done
    );
    assert!(
        runner
            .done_response(space, request)
            .await
            .unwrap()
            .is_none_or(|r| r.body.is_empty())
    );
    drop(runner);
    fixture.online(runtime, client).await;
    assert!(ran(&use_once(&fixture, handle).await));
    fixture.stop().await;
}

/// §7.11 "exchange" and AF5, §20.1, through the shipped programs: a person puts a cloud account's
/// key, and then has a token issued with it. Every token is their own decision on their separate
/// device: without it, or without the controller's grant that names the key, the issuer hears
/// nothing. The token works like any other secret and never reaches the endpoint. When the daemon
/// dies with the answer, the token is fetched from custody and none is issued again.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_has_each_cloud_token_issued_with_a_key_in_custody() {
    use rtk_testkit::credential_api::ASSERTING_ACCOUNT;
    let canaries = [(); 2].map(|()| Canary::generate(&mut rand_core::OsRng));
    let scanner = CanaryScanner::new(
        canaries
            .iter()
            .map(|canary| Canary::new(canary.value().to_vec()).unwrap()),
    )
    .unwrap();
    let mut fixture = secret::Fixture::fleet(
        common::Backend::Sqlite,
        &[&canaries],
        None,
        &["adapter-cloud"],
    )
    .await
    .pop()
    .unwrap();
    let made = std::process::Command::new("/usr/bin/openssl")
        .args(["genpkey", "-algorithm", "RSA", "-outform", "DER"])
        .args(["-pkeyopt", "rsa_keygen_bits:2048"])
        .output()
        .unwrap();
    assert!(made.status.success());
    let origin = fixture.api.origin();
    let one = |value: &str| serde_json::json!({"kind": "enumeration", "values": [value]});
    let (key, proposal) = fixture
        .import_value(&zeroize::Zeroizing::new(made.stdout), |metadata| {
            metadata["kind"] = "signing-key".into();
            let policy = &mut metadata["policy"];
            policy["contained_uses"] = serde_json::json!([]);
            policy["bound_uses"] = serde_json::json!([{
                "adapter": "assertion-exchange",
                "operation": "exchange",
                "parameters": {
                    "profile": one("gcp"),
                    "token_path": one("/oauth/token"),
                    "client_id": one(ASSERTING_ACCOUNT),
                    "scope": one("read"),
                    "kid": one("key1"),
                },
                "charged": false,
                "twin": null,
                "destination": {"kind": "origin", "origin": origin},
                "rate": {"uses": 4, "per": 60_000},
            }]);
        })
        .await;
    let (issuer, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);

    let refused = fixture.mint(key, 600).await;
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    let asked = fixture.mint(key, 50).await;
    assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
    let (handle, proposal) = fixture.proposal(&asked).await;
    // Test each grant separately. The ordinary mint here also asks for pass-through,
    // which by itself would already send the person to a second device.
    let (_, creation) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    let mut mint = creation.unwrap();
    mint.policy.uses = issuer.uses;
    let mut top_up = mint.policy.clone();
    top_up.budget.grown = Some(rtk_secrets::budget::Growth {
        first: 2,
        alone: 2,
        seconded: 1,
    });
    for decision in [
        rtk_codec::to_vec(&mint).unwrap(),
        rtk_codec::to_vec(&top_up).unwrap(),
    ] {
        let supplied = rtk_proto::Proposal {
            decision,
            ..proposal.clone()
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        let shown = serde_json::json!({"proposal": Rce::new(&supplied).unwrap()});
        std::fs::write(file.path(), shown.to_string()).unwrap();
        let (_, answer) = fixture
            .daemon
            .cli(
                &[
                    "confirm",
                    &proposal.id.to_string(),
                    "--security-key",
                    "--proposal-file",
                    file.path().to_str().unwrap(),
                ],
                None,
            )
            .await;
        assert_eq!(
            answer["reply"]["outcome"], "separation-required",
            "{answer}"
        );
        assert!(
            answer.to_string().contains("rtkd device confirm"),
            "{answer}"
        );
    }
    // The grants of the new secret's own uses are not a decision to issue it.
    let grants = fixture.grants(&proposal);
    let (shown, digest) = rtkd_core::ops::secret::render_activation(&proposal, &grants).unwrap();
    for named in [ASSERTING_ACCOUNT, &origin, "Nobody can list or revoke it"] {
        assert!(shown.contains(named), "{shown}");
    }
    let without = secret::Fixture::crafted(
        &proposal,
        &fixture.keys.confirming_device,
        fixture.confirming,
        digest,
        rtk_proto::CeremonyChannel::SeparateDevice,
        rtk_proto::CeremonyDecision::Confirm,
        rtk_env::Clock::now(&rtk_env::SystemClock),
        &grants,
    );
    let answer = fixture.daemon.call::<ops::Confirm>(&without).await;
    assert!(
        matches!(
            answer.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::CeremonyRequired,
                ..
            }
        ),
        "{:?}",
        answer.reply
    );
    assert_eq!(fixture.api.redeemed(), 0, "the issuer heard nothing");
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    assert_eq!(fixture.api.redeemed(), 1);
    let again = fixture.daemon.call::<ops::Confirm>(&confirmation).await;
    assert!(
        matches!(again.reply, Reply::Reported { .. }),
        "{:?}",
        again.reply
    );
    assert_eq!(fixture.api.redeemed(), 1, "one decision, one token");
    let response = use_once(&fixture, handle).await;
    assert!(ran(&response), "a use of the issued token: {response}");
    secret::scan_endpoint(
        &scanner,
        fixture.daemon.process.as_ref().unwrap().child.id(),
    );

    fixture.restart(Some("executor.pb3=crash")).await;
    let asked = fixture.mint(key, 50).await;
    let (next, proposal) = fixture.proposal(&asked).await;
    let confirmation = fixture.confirm(&proposal).await;
    let crashed = fixture
        .daemon
        .client
        .call::<ops::Confirm>(&confirmation, support::WAIT)
        .await;
    assert!(crashed.is_err(), "the daemon died with the answer");
    assert_eq!(fixture.api.redeemed(), 2);
    fixture.restart(None).await;
    settled(&fixture.daemon).await;
    tokio::time::timeout(support::WAIT, async {
        while !ran(&use_once(&fixture, next).await) {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the second token works without another decision");
    assert_eq!(fixture.api.redeemed(), 2, "and none was issued again");
    fixture.stop().await;
}

/// §10.6, the secret creation row: the issuer issues, and its answer is lost. One that offers to
/// close an exchange is asked to, and revokes the credential nobody holds. The secret is then not
/// there, and nothing is left to reconcile.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_orphaned_credential_is_revoked_at_its_issuer() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    fixture.api.lose_tokens();
    let settlement_url = format!("{}/oauth/settle", fixture.api.origin());
    let (_, proposal) = fixture
        .exchange_with(
            rtk_testkit::credential_api::AUTHORIZATION_CODE.as_bytes(),
            |request| request["exchange"]["settlement_url"] = settlement_url.into(),
        )
        .await;
    let (rendered, _) = rtkd_core::ops::secret::render_activation(&proposal, &[]).unwrap();
    assert!(
        rendered.contains("/oauth/settle is asked to revoke"),
        "the person sees who may be asked: {rendered}"
    );
    let confirmation = fixture.confirm(&proposal).await;
    let reply = fixture.daemon.call::<ops::Confirm>(&confirmation).await;
    assert!(
        matches!(
            reply.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::OutcomeUnknown { .. },
                ..
            }
        ),
        "{:?}",
        reply.reply
    );
    assert_eq!(fixture.api.redeemed(), 1);
    settled(&fixture.daemon).await;
    assert_eq!(fixture.api.revoked(), 1);
    assert_eq!(fixture.api.redeemed(), 1);
    fixture.stop().await;
}

/// §10.6. End an exchange before recovery can install it. In one case only the issuer
/// has the answer, in the other the custodian already sealed it before the endpoint died.
#[cfg(target_os = "linux")]
async fn end_during_exchange(rotation: bool) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let previous = if rotation {
        let (handle, first) = fixture
            .generate(
                serde_json::json!({"kind": "token", "bytes": 32}),
                None,
                |_| {},
            )
            .await;
        let first = first.expect_err("activation is required");
        completed(
            fixture
                .daemon
                .call::<ops::Confirm>(&fixture.confirm(&first).await)
                .await,
        );
        fixture.api.lose_tokens();
        fixture.restart(Some("secret.exchange.recover=error")).await;
        Some(handle)
    } else {
        fixture.restart(Some("executor.pb3=crash")).await;
        None
    };
    let settlement_url = format!("{}/oauth/settle", fixture.api.origin());
    let (handle, proposal) = fixture
        .exchange_with(
            rtk_testkit::credential_api::AUTHORIZATION_CODE.as_bytes(),
            |request| {
                if let Some(previous) = previous {
                    request["rotates"] = serde_json::json!(previous);
                }
                request["exchange"]["settlement_url"] = settlement_url.into();
            },
        )
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    let reply = fixture
        .daemon
        .client
        .call::<ops::Confirm>(&confirmation, support::WAIT)
        .await;
    if rotation {
        assert_eq!(Some(handle), previous);
        assert!(matches!(
            reply.unwrap().reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::OutcomeUnknown { .. },
                ..
            }
        ));
    } else {
        assert!(reply.is_err());
        fixture.restart(Some("secret.exchange.recover=error")).await;
    }
    assert_eq!(fixture.api.redeemed(), 1);
    let end = fixture
        .daemon
        .call::<ops::SecretRevoke>(&SecretRequest { handle })
        .await;
    assert!(matches!(
        end.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::DurablyQueued,
            ..
        }
    ));
    assert_eq!(fixture.api.revoked(), 0);
    for _ in 0..2 {
        fixture.restart(None).await;
        settled(&fixture.daemon).await;
        assert_eq!(fixture.api.revoked(), 1);
        assert_eq!(fixture.api.redeemed(), 1);
        assert!(!ran(&use_once(&fixture, handle).await));
    }
    fixture.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_an_unknown_rotation_keeps_the_duty_to_close_the_issuers_key() {
    end_during_exchange(true).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_a_sealed_but_uninstalled_exchange_revokes_instead_of_installing() {
    end_during_exchange(false).await;
}

/// §10.6, §7.11 "rotate": a rotation by an exchange whose end nobody knows is not replaced by another
/// one, because its record alone leads to the credential. A person who says that the credential
/// exists has not said that it is gone. Settled as abandoned, which they confirm on their other
/// device, the secret rotates again.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_exchange_holds_its_rotation_until_it_is_abandoned() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let token = serde_json::json!({"kind": "token", "bytes": 32});
    let (handle, first) = fixture.generate(token.clone(), None, |_| {}).await;
    let first = first.expect_err("the pass-through use's grant needs the ceremony");
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&first).await)
            .await,
    );
    fixture.api.lose_tokens();
    let (rotated, rotation) = fixture
        .exchange_with(
            rtk_testkit::credential_api::AUTHORIZATION_CODE.as_bytes(),
            |request| request["rotates"] = serde_json::json!(handle),
        )
        .await;
    assert_eq!(rotated, handle);
    let unknown = fixture
        .daemon
        .call::<ops::Confirm>(&fixture.confirm(&rotation).await)
        .await;
    assert!(
        matches!(
            unknown.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::OutcomeUnknown { .. },
                ..
            }
        ),
        "{:?}",
        unknown.reply
    );
    let open = unknown_effects(&fixture.daemon).await;
    let [effect] = open.as_slice() else {
        panic!("exactly the exchange: {open:?}");
    };
    let request = effect.request;
    let resolve = async |resolution: rtk_proto::Resolution| {
        let arguments = serde_json::json!({
            "request": request, "attempt": null, "resolution": resolution, "note": "",
        })
        .to_string();
        let (_, reply) = fixture
            .daemon
            .cli(&["reconcile", "--args", &arguments], None)
            .await;
        reply["reply"].clone()
    };
    let rotate = async || {
        let metadata = fixture.metadata(0, |metadata| {
            metadata["origin"] = "generate".into();
            metadata["declared_entropy_bits"] = serde_json::Value::Null;
        });
        let arguments =
            serde_json::json!({"metadata": metadata, "generate": token, "rotates": handle});
        let (_, reply) = fixture
            .daemon
            .cli(
                &["secret", "put", "--metadata", &arguments.to_string()],
                None,
            )
            .await;
        reply["reply"].clone()
    };
    let held = |reply: &serde_json::Value| {
        let reason = reply["reason"].as_str().unwrap_or_default();
        reason.contains(&request.to_string()) && reason.contains("`abandoned`")
    };
    let refused = rotate().await;
    assert!(held(&refused), "{refused}");
    let said = resolve(rtk_proto::Resolution::ConfirmedDone).await;
    assert_eq!(said["outcome"], "durably-queued", "{said}");
    assert!(unknown_effects(&fixture.daemon).await.is_empty());
    let refused = rotate().await;
    assert!(held(&refused), "{refused}");

    // It was decided before, so a person changes it.
    let asked = resolve(rtk_proto::Resolution::Abandoned).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    let proposal = completed(
        fixture
            .daemon
            .call::<ops::ProposalGet>(&ProposalRequest {
                proposal: serde_json::from_value(asked["proposal_id"].clone()).unwrap(),
            })
            .await,
    )
    .proposal
    .decode()
    .unwrap();
    let rendered = rtk_sdk::render_proposal(&proposal).unwrap();
    let confirmation = secret::Fixture::crafted(
        &proposal,
        &fixture.keys.confirming_device,
        fixture.confirming,
        rendered.digest,
        rtk_proto::CeremonyChannel::SeparateDevice,
        rtk_proto::CeremonyDecision::Confirm,
        rtk_env::Clock::now(&rtk_env::SystemClock),
        &[],
    );
    let confirmed = fixture.daemon.call::<ops::Confirm>(&confirmation).await;
    assert!(
        matches!(
            confirmed.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: rtk_types::Outcome::DurablyQueued,
                    ..
                }
        ),
        "{:?}",
        confirmed.reply
    );
    // Give the background reconciler the first turn. Once it has closed
    // the exchange, a restart must not revive the old proposal or reuse
    // generation two. No second redemption is needed.
    let old = ProposalRequest {
        proposal: rotation.id,
    };
    tokio::time::timeout(std::time::Duration::from_secs(150), async {
        loop {
            match fixture.daemon.call::<ops::ProposalGet>(&old).await.reply {
                Reply::Reported {
                    outcome: rtk_types::Outcome::NotFound,
                    ..
                } => break,
                Reply::Completed { .. } => {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await
                }
                _ => panic!("unexpected reply while waiting for the abandoned rotation"),
            }
        }
    })
    .await
    .expect("the reconciler retires the spent proposal");
    fixture.restart(None).await;
    let (same, next) = fixture.generate(token, Some(handle), |_| {}).await;
    assert_eq!(same, handle);
    let next = next.expect_err("the replacement still needs a grant");
    assert_ne!(next.id, rotation.id);
    let (policy, _) = rtkd_core::ops::secret::activation_decision(&next.decision).unwrap();
    assert_eq!(policy.generation, rtk_types::Generation(3));
    assert_eq!(fixture.api.redeemed(), 1);
    fixture.stop().await;
}

/// §7.11, §10.6: a use of a secret whose answer died with the daemon is settled from the custodian's
/// own record. The destination is not called again.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_use_whose_answer_was_lost_is_settled_from_custody() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture
        .exchange(rtk_testkit::credential_api::AUTHORIZATION_CODE.as_bytes())
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    fixture.restart(Some("executor.pb3=crash")).await;
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    let tool = "curl --silent -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"";
    let arguments = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        tool,
        "tool",
        &pinned,
    ];
    let _ = fixture.daemon.run_cli(true, &arguments, None).await;
    assert_eq!(fixture.api.authorized(), 1, "the destination was called");
    fixture.restart(None).await;
    settled(&fixture.daemon).await;
    assert_eq!(fixture.api.authorized(), 1, "and never again");
    fixture.stop().await;
}

/// §10.3, §7.11 step 4: a confined run asks once, and each use its tool makes is a step of that
/// request, with an attempt, an outcome and a spend of its own.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_asks_once_and_each_of_its_uses_is_a_step() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    let tool = "for use in 1 2; do curl --fail --silent -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\" || exit 1; done";
    let arguments = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        tool,
        "tool",
        &pinned,
    ];
    let (_, response) = fixture.daemon.cli(&arguments, None).await;
    assert!(ran(&response), "{response}");
    assert_eq!(fixture.api.authorized(), 2);
    assert!(unknown_effects(&fixture.daemon).await.is_empty());
    let spends: std::collections::BTreeSet<_> = fixture
        .ledger(handle)
        .await
        .into_iter()
        .filter(|entry| entry.stamp.is_some())
        .map(|entry| entry.attempt.expect("a spend names its attempt"))
        .collect();
    assert_eq!(spends.len(), 2);
    let (runtime, client) = fixture.offline().await;
    let sdk = runtime.endpoint();
    let mut asked = Vec::new();
    for message in sdk.history(fixture.up.solo.space).await.unwrap() {
        if message.kind == rtk_types::Kind::Request
            && let rtk_proto::Payload::Request(request) =
                sdk.body(message.message).await.unwrap().payload
            && request.op == "secret.use"
            && let Some(MessageContent::Request {
                request: Some(request),
                ..
            }) = sdk.message_view(message.message).await.unwrap().content
        {
            asked.push(request);
        }
    }
    assert_eq!(asked.len(), 1, "one request for both uses");
    let attempts = rtk_sdk::EffectRunner::new(sdk.clone())
        .attempt_records(fixture.up.solo.space, asked[0])
        .await
        .unwrap();
    let effects: std::collections::BTreeSet<_> = attempts
        .iter()
        .map(|record| record.statement.effect_id)
        .collect();
    assert_eq!(effects.len(), 2);
    client.stop().await.unwrap();
    fixture.stop().await;
}

/// §7.11 step 4. PB2 follows the journal acknowledgment, before the
/// runner forwards anything to the custodian. Each fixture makes one request.
#[cfg(target_os = "linux")]
async fn check_journaled_use(
    fixture: &mut secret::Fixture,
    handle: rtk_types::SecretHandleId,
    clause: &str,
    scanner: &CanaryScanner,
    raw: &[u8],
) {
    assert!(
        String::from_utf8_lossy(&fixture.daemon.process.as_ref().unwrap().stderr())
            .contains("rtk failpoint executor.pb2: crash")
    );
    let (runtime, client) = fixture.offline().await;
    let sdk = runtime.endpoint();
    let mut found = 0;
    for message in sdk.history(fixture.up.solo.space).await.unwrap() {
        if message.kind != rtk_types::Kind::Request {
            continue;
        }
        let rtk_proto::Payload::Request(req) = sdk.body(message.message).await.unwrap().payload
        else {
            continue;
        };
        if req.op != "secret.use" {
            continue;
        }
        found += 1;
        let Some(MessageContent::Request {
            request: Some(request),
            ..
        }) = sdk.message_view(message.message).await.unwrap().content
        else {
            panic!("the journal's request");
        };
        // A contained use is a step of the run's request, which the journal alone tells of.
        let step = clause.starts_with("contained");
        let runner = rtk_sdk::EffectRunner::new(sdk.clone());
        tokio::time::timeout(support::WAIT, async {
            loop {
                let known = if step {
                    let known = runner.attempt_records(message.message.space, request).await;
                    known.unwrap().pop()
                } else {
                    let known = runner
                        .journaled_attempt(message.message.space, request)
                        .await;
                    known.unwrap()
                };
                if let Some(attempt) = known {
                    assert_eq!(attempt.statement.request_id, request);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        })
        .await
        .expect("acknowledged before custody");
        assert!(scanner.scan(&req.args).is_empty());
        assert!(!req.args.windows(raw.len()).any(|bytes| bytes == raw));
        let (id, name, params, digest): (
            rtk_types::SecretHandleId,
            String,
            Option<rtk_custodian::adapter::ParamMap>,
            Option<[u8; 32]>,
        ) = rtk_codec::from_slice(&req.args).unwrap();
        assert_eq!(id, handle);
        assert_eq!(name, if step { "run" } else { clause });
        assert_eq!(params.is_some(), clause == "bound:openai:generate");
        assert!(digest.is_some());
    }
    assert_eq!(found, 1);
    client.stop().await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_confined_request_forms_name_the_handle_before_custody() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    fixture.restart(Some("executor.pb2=crash")).await;
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    let tool = r#"curl --silent -H "Authorization: Bearer $CREDENTIAL" "$1/resource""#;
    let _ = fixture
        .daemon
        .run_cli(
            true,
            &[
                "run",
                "--secret",
                &mount,
                "--",
                "/usr/bin/sh",
                "-c",
                tool,
                "tool",
                &pinned,
            ],
            None,
        )
        .await;
    assert_eq!(fixture.api.authorized(), 0);
    let scanner = CanaryScanner::new([canary]).unwrap();
    check_journaled_use(&mut fixture, handle, "contained-0", &scanner, b"/resource").await;
    fixture.stop().await;
    let mut provider = Provider::start(common::Backend::Sqlite).await;
    provider.fixture.restart(Some("executor.pb2=crash")).await;
    let arguments = provider.arguments(true);
    let args: Vec<_> = arguments.iter().map(String::as_str).collect();
    let _ = provider.fixture.daemon.run_cli(true, &args, None).await;
    assert!(provider.fixture.api.completions().is_empty());
    check_journaled_use(
        &mut provider.fixture,
        provider.handle,
        "bound:openai:generate",
        &provider.scanner,
        b"say hello",
    )
    .await;
    provider.fixture.stop().await;
}

/// §7.11, CI-1: a run with a charged use tells the custodian how much room its cell still needs. Once
/// the budget has no such room, an answer that would tie the cell to it is refused as
/// `cell-would-seal`, before anything is sent.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_says_what_its_charged_use_still_needs() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let backend = common::Backend::Sqlite;
    let mut fixture = secret::Fixture::with_features(backend, &canary, TYPED_FEATURES).await;
    let origin = fixture.api.origin();
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            let bound = |operation: &str, parameter: &str, charged: bool| {
                serde_json::json!({
                    "adapter": "acme-http",
                    "operation": operation,
                    "parameters": {parameter: {"kind": "text", "max_bytes": 32}},
                    "charged": charged,
                    "twin": null,
                    "destination": {"kind": "origin", "origin": origin, "method": null, "path_prefix": null},
                    "rate": {"uses": 10, "per": 60_000}
                })
            };
            let policy = &mut metadata["policy"];
            policy["contained_uses"] = serde_json::json!([]);
            policy["bound_uses"] = serde_json::json!([
                bound("get_order", "order", false),
                bound("verify_key_prefix", "prefix", true),
            ]);
            // One answer of the predicate is all the budget there is.
            policy["q_l"] = 1.into();
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let body = |operation: &str, parameters: serde_json::Value| {
        serde_json::json!({
            "use": format!("bound:acme-http:{operation}"),
            "parameters": parameters
        })
        .to_string()
    };
    let mount = format!("ACME={handle}@acme-http");
    let (probe, read) = (
        body("verify_key_prefix", serde_json::json!({"prefix": "00"})),
        body("get_order", serde_json::json!({"order": "o1"})),
    );
    let arguments = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        "for body; do curl --silent --data \"$body\" \"$ACME\"; printf '\\n'; done",
        "tool",
        &probe,
        &read,
    ];
    let response = fixture.daemon.cli(&arguments, None).await.1;
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("charged run: {response}"));
    let lines: Vec<&str> = result.output.lines().collect();
    assert_eq!(lines.len(), 2, "{}", result.output);
    let answer: serde_json::Value = serde_json::from_str(lines[0])
        .unwrap_or_else(|_| panic!("the predicate's answer: {}", result.output));
    assert!(answer.get("match").is_some(), "{answer}");
    assert_eq!(lines[1], "cell-would-seal");
    fixture.stop().await;
}

/// The adapters the typed-use tests mount: one build serves them all.
#[cfg(target_os = "linux")]
const TYPED_FEATURES: &[&str] = &["adapter-crypto", "adapter-reference", "adapter-llm"];

/// A provider key under an OpenAI-style bound use, a strict monetary ledger with its price table,
/// and the typed provider call a tool makes through `rtk run` (§14.3).
#[cfg(target_os = "linux")]
struct Provider {
    billing: rtk_crypto::SigningKey,
    fixture: secret::Fixture,
    ledger: rtk_delivery::BudgetId,
    handle: rtk_types::SecretHandleId,
    mount: String,
    body: String,
    scanner: CanaryScanner,
}
#[cfg(target_os = "linux")]
impl Provider {
    async fn start(backend: common::Backend) -> Self {
        Self::with_rate(backend, 10).await
    }
    /// The provider fixture whose bound use allows `uses` calls a minute.
    async fn with_rate(backend: common::Backend, uses: u64) -> Self {
        Self::for_model(backend, uses, "gpt-test", false).await
    }
    async fn for_model(backend: common::Backend, uses: u64, model: &str, stream: bool) -> Self {
        // The custodian's conversation type, by its RCE field and variant names.
        #[derive(serde::Serialize)]
        struct Conversation {
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            stream: bool,
            messages: Vec<Message>,
        }
        #[derive(serde::Serialize)]
        struct Message {
            role: Role,
            text: String,
        }
        #[derive(serde::Serialize)]
        #[serde(rename_all = "lowercase")]
        enum Role {
            User,
        }
        let canary = Canary::generate(&mut rand_core::OsRng);
        let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
        let fixture = secret::Fixture::with_features(backend, &canary, TYPED_FEATURES).await;
        let origin = fixture.api.origin();
        let (handle, proposal) = fixture
            .import_with(&canary, |metadata| {
                metadata["policy"]["acknowledgments"] = serde_json::json!([
                    "acknowledged: reveal-equivalent",
                    "acknowledged: same-host-custody"
                ]);
                metadata["policy"]["contained_uses"] = serde_json::json!([]);
                metadata["policy"]["bound_uses"] = serde_json::json!([{
                    "adapter": "openai",
                    "operation": "generate",
                    "parameters": {
                        "model": {"kind": "enumeration", "values": [model]},
                        "max_tokens": {"kind": "integer", "min": 1, "max": 4096}
                    },
                    "charged": false,
                    "twin": null,
                    "destination": {"kind": "origin", "origin": origin, "method": null, "path_prefix": null},
                    "rate": {"uses": uses, "per": 60_000}
                }]);
            })
            .await;
        completed(
            fixture
                .daemon
                .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
                .await,
        );
        let billing =
            rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
        let ledger = rtk_delivery::BudgetId([7; 16]);
        for command in [
            rtk_delivery::BudgetCommand::Create {
                ledger,
                mode: rtk_delivery::BudgetMode::Strict,
                control: rtk_delivery::CredentialControl::Controlled,
                ceiling: 10_000_000,
                concurrency: 4,
            },
            rtk_delivery::BudgetCommand::BindProvider {
                report_key: Some(Box::new(billing.verifying_key())),
                model: rtk_delivery::ProviderModel {
                    adapter: "openai".into(),
                    model: "gpt-test".into(),
                },
                limits: rtk_delivery::CostInput {
                    max_input: Some(262_144),
                    max_output: Some(4096),
                    provider_output_cap: true,
                    tool_cost: Some(0),
                },
                ledger,
                prices: Some(rtk_delivery::PriceTable {
                    version: rtk_types::Generation(1),
                    input_price: 1,
                    output_price: 10,
                }),
            },
        ] {
            completed(
                fixture
                    .daemon
                    .call::<ops::BudgetApply>(&BudgetRequest {
                        command: Rce::new(&command).unwrap(),
                    })
                    .await,
            );
        }
        let conversation = rtk_codec::to_vec(&Conversation {
            stream,
            messages: vec![Message {
                role: Role::User,
                text: "say hello".into(),
            }],
        })
        .unwrap();
        let body = serde_json::json!({
            "use": "bound:openai:generate",
            "parameters": {"model": model, "max_tokens": 64},
            "content_base64": data_encoding::BASE64.encode(&conversation),
        })
        .to_string();
        Self {
            billing,
            fixture,
            ledger,
            handle,
            mount: format!("LLM={handle}@openai"),
            body,
            scanner,
        }
    }
    /// The `rtk run` arguments of the tool's provider call, under the ledger or without one.
    fn arguments(&self, budgeted: bool) -> Vec<String> {
        let budget = serde_json::to_value(Rce::new(&self.ledger).unwrap()).unwrap();
        let mut arguments = vec!["run".to_owned()];
        if budgeted {
            arguments.extend(["--budget".to_owned(), budget.as_str().unwrap().to_owned()]);
        }
        arguments.extend(
            [
                "--secret",
                &self.mount,
                "--",
                "/usr/bin/sh",
                "-c",
                "curl --fail --silent --show-error --data \"$1\" \"$LLM\"",
                "tool",
                &self.body,
            ]
            .map(str::to_owned),
        );
        arguments
    }
    /// The tool's provider call through `rtk run`, under the ledger or without one.
    async fn run(&self, budgeted: bool) -> serde_json::Value {
        let arguments = self.arguments(budgeted);
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        self.fixture.daemon.cli(&arguments, None).await.1
    }
    /// Start the ledgered provider call through `rtk run`, without waiting for its answer.
    async fn start_run(&self) -> Process {
        let daemon = &self.fixture.daemon;
        let mut command = Command::new(support::binary("rtk-cli", "rtk").await);
        command
            .arg("--json")
            .args(self.arguments(true))
            .env_clear()
            .env("RTK_API_SOCKET", daemon.state.path().join("api/rtkd.sock"))
            .env("RTK_API_TOKEN", daemon.authorization.as_str());
        let mut process = Process::spawn(command, &daemon.state.path().join("captures"), "cli");
        drop(process.child.stdin.take());
        process
    }
    /// The ledger's `(reserved, settled, disputed)` amounts, or none while the daemon reports
    /// a required role unavailable (a custodian being restarted).
    async fn amounts(&self) -> Option<(u64, u64, u64)> {
        let response = self
            .fixture
            .daemon
            .call::<ops::BudgetGet>(&BudgetGetRequest {
                ledger: Rce::new(&self.ledger).unwrap(),
            })
            .await;
        if let Reply::Reported {
            outcome: rtk_types::Outcome::TargetUnavailable,
            ..
        } = &response.reply
        {
            return None;
        }
        let view = completed(response).decode().unwrap();
        Some((view.reserved, view.settled, view.disputed))
    }
    /// Wait until the ledger holds `expected`, and say what it held last.
    async fn settles_to(&self, expected: (u64, u64, u64)) -> Option<(u64, u64, u64)> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            let amounts = self.amounts().await;
            if amounts == Some(expected) || std::time::Instant::now() > deadline {
                return amounts;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
    /// Wait until the provider has accepted the held call.
    async fn accepted(&self) {
        tokio::time::timeout(
            std::time::Duration::from_secs(180),
            self.fixture.api.completion_accepted(),
        )
        .await
        .expect("the provider accepted the call");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_call_needs_a_price_for_the_actual_model() {
    let mut provider = Provider::for_model(common::Backend::Sqlite, 10, "unpriced", false).await;
    let refused = provider.run(true).await;
    assert_eq!(
        refused["reply"]["outcome"], "budget-unboundable",
        "{refused}"
    );
    assert!(provider.fixture.api.completions().is_empty());
    assert_eq!(provider.amounts().await, Some((0, 0, 0)));
    provider.fixture.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_call_with_explicit_advisory_permission_runs_without_a_price() {
    use rtk_delivery::{BudgetCommand, BudgetMode, CredentialControl};
    let mut provider = Provider::start(common::Backend::Sqlite).await;
    let ledger = rtk_delivery::BudgetId([8; 16]);
    provider.ledger = ledger;
    for command in [
        BudgetCommand::Create {
            ledger,
            mode: BudgetMode::Advisory,
            control: CredentialControl::Controlled,
            ceiling: 0,
            concurrency: 1,
        },
        BudgetCommand::BindProvider {
            ledger,
            model: rtk_delivery::ProviderModel {
                adapter: "openai".into(),
                model: "gpt-test".into(),
            },
            limits: rtk_delivery::CostInput {
                max_input: Some(262144),
                max_output: Some(64),
                provider_output_cap: true,
                tool_cost: Some(0),
            },
            prices: None,
            report_key: None,
        },
    ] {
        completed(
            provider
                .fixture
                .daemon
                .call::<ops::BudgetApply>(&BudgetRequest {
                    command: Rce::new(&command).unwrap(),
                })
                .await,
        );
    }
    // Each response releases the only slot even though there is no currency conversion.
    for _ in 0..2 {
        let answer = provider.run(true).await;
        let run: RunResult = serde_json::from_value(answer["reply"]["result"].clone())
            .unwrap_or_else(|_| panic!("{answer}"));
        let output: serde_json::Value = serde_json::from_str(run.output.trim()).unwrap();
        assert_eq!(output["budget"], "advisory, no bound");
        assert_eq!(output["text"], "hello");
    }
    assert_eq!(provider.fixture.api.completions(), [64, 64]);
    let view = completed(
        provider
            .fixture
            .daemon
            .call::<ops::BudgetGet>(&BudgetGetRequest {
                ledger: Rce::new(&ledger).unwrap(),
            })
            .await,
    )
    .decode()
    .unwrap();
    assert!(view.advisory && view.reservations.is_empty());
    assert_eq!(view.finite_overshoot_bound, None);
    provider.fixture.stop().await;
}

/// SEC-14.3-CREDENTIAL-PROXY (§14.3): `rtk run` admits a provider call only after reserving its
/// defensible maximum against the run's ledger, binds that reservation into the custodian's
/// use, caps the provider's output at it, and settles the ledger on the usage the provider
/// reported to the custodian. Without a ledger nothing reaches the provider.
#[cfg(target_os = "linux")]
async fn provider_reservation(backend: common::Backend) {
    use rtk_testkit::credential_api::{COMPLETION_TOKENS, PROMPT_TOKENS};
    let mut provider = Provider::start(backend).await;
    // Without a ledger the provider is never called.
    let refused = provider.run(false).await;
    assert_eq!(
        refused["reply"]["outcome"],
        "budget-denied",
        "a provider call without a ledger: {refused}; daemon diagnostics: {}",
        String::from_utf8_lossy(&provider.fixture.daemon.process.as_ref().unwrap().stderr())
    );
    assert!(provider.fixture.api.completions().is_empty());
    let response = provider.run(true).await;
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("provider call: {response}"));
    assert_eq!(result.exit, Some(0), "tool output: {}", result.output);
    let projection: serde_json::Value = serde_json::from_str(result.output.trim()).unwrap();
    assert_eq!(
        projection,
        serde_json::json!({"text": "hello", "input_tokens": PROMPT_TOKENS,
                           "output_tokens": COMPLETION_TOKENS})
    );
    assert_eq!(
        provider.fixture.api.completions(),
        vec![64],
        "the provider's own output limit is the reserved one"
    );
    assert_eq!(
        provider.amounts().await,
        Some((0, PROMPT_TOKENS + 10 * COMPLETION_TOKENS, 0)),
        "settled on the provider's usage, nothing left reserved"
    );
    secret::scan_endpoint(
        &provider.scanner,
        provider.fixture.daemon.process.as_ref().unwrap().child.id(),
    );
    provider.fixture.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_a_running_generation_closes_the_provider_socket_sqlite() {
    cancel_generation(common::Backend::Sqlite).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_a_running_generation_closes_the_provider_socket_postgres() {
    cancel_generation(common::Backend::Postgres).await;
}

#[cfg(target_os = "linux")]
async fn cancel_generation(backend: common::Backend) {
    let mut provider = Provider::for_model(backend, 10, "gpt-test", true).await;
    provider.fixture.api.hold_completion();
    let run = provider.start_run().await;
    provider.accepted().await;
    let daemon = &provider.fixture.daemon;
    let view = completed(
        daemon
            .call::<ops::BudgetGet>(&BudgetGetRequest {
                ledger: Rce::new(&provider.ledger).unwrap(),
            })
            .await,
    )
    .decode()
    .unwrap();
    // Four bytes per token are not assumed: reserve the whole byte cap plus output.
    let maximum = 262_144 + 64 * 10;
    assert_eq!(view.reserved, maximum);
    assert_eq!(view.reservations.len(), 1);
    let request = rtk_types::RequestId::from_bytes(*view.reservations[0].id.as_bytes());
    let command = rtk_delivery::BudgetCommand::Cancel {
        ledger: provider.ledger,
        request,
    };
    completed(
        daemon
            .call::<ops::BudgetApply>(&BudgetRequest {
                command: Rce::new(&command).unwrap(),
            })
            .await,
    );
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        provider.fixture.api.completion_disconnected(),
    )
    .await
    .expect("provider observed cancellation before its response or network timeout");
    assert_eq!(provider.amounts().await, Some((0, maximum, maximum)));
    assert_eq!(provider.fixture.api.completions(), [64]);
    drop(run);
    provider.fixture.stop().await;
}

/// The daemon's custodian child: the one whose command line names the custodian role.
#[cfg(target_os = "linux")]
fn custodian_child(daemon: u32) -> nix::unistd::Pid {
    for task in std::fs::read_dir(format!("/proc/{daemon}/task")).unwrap() {
        let children =
            std::fs::read_to_string(task.unwrap().path().join("children")).unwrap_or_default();
        for child in children.split_whitespace() {
            let command = std::fs::read(format!("/proc/{child}/cmdline")).unwrap_or_default();
            let named = |word: &[u8]| command.windows(word.len()).any(|part| part == word);
            if named(b"custodian") && !named(b"sandbox") {
                return nix::unistd::Pid::from_raw(child.parse().unwrap());
            }
        }
    }
    panic!("the daemon runs its custodian as a child");
}

/// SEC-14.3-CREDENTIAL-PROXY (§14.3): "Ambiguous outcomes (a timeout, a lost connection, a
/// provider-side retry) settle at the reserved maximum until the provider's usage reports
/// reconcile them." The provider accepts the call; the custodian that made it is lost before
/// its answer reaches the gate. The call path itself holds the reservation's maximum disputed,
/// instead of leaving it reserved until a restart's recovery.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_call_whose_custodian_answer_is_lost_holds_its_maximum_disputed_sqlite() {
    let mut provider = Provider::start(common::Backend::Sqlite).await;
    provider.fixture.api.hold_completion();
    let daemon = provider.fixture.daemon.process.as_ref().unwrap().child.id();
    let run = provider.start_run().await;
    provider.accepted().await;
    // The provider accepted the work: its maximum is reserved.
    let (maximum, settled, disputed) = provider.amounts().await.unwrap();
    assert!(maximum > 0);
    assert_eq!((settled, disputed), (0, 0));
    nix::sys::signal::kill(custodian_child(daemon), nix::sys::signal::Signal::SIGKILL).unwrap();
    provider.fixture.api.release_completion();
    // Settled at the reserved maximum, which stays disputed until usage reports reconcile it.
    assert_eq!(
        provider.settles_to((0, maximum, maximum)).await,
        Some((0, maximum, maximum)),
        "held at the reserved maximum, disputed"
    );
    assert_eq!(provider.fixture.api.completions(), vec![64]);
    drop(run);
    let daemon = &provider.fixture.daemon;
    let ledger = provider.ledger;
    let held = completed(
        daemon
            .call::<ops::BudgetGet>(&BudgetGetRequest {
                ledger: Rce::new(&ledger).unwrap(),
            })
            .await,
    )
    .decode()
    .unwrap();
    let request = rtk_types::RequestId::from_bytes(*held.reservations[0].id.as_bytes());
    let report = rtk_proto::Signed::sign(
        rtk_delivery::ProviderUsage {
            reference: provider
                .fixture
                .api
                .usage_reference()
                .expect("reference arrived with the provider call"),
            input_tokens: 12,
            output_tokens: 5,
        },
        &provider.billing,
    )
    .unwrap();
    let reconcile = async |report| {
        daemon
            .call::<ops::BudgetApply>(&BudgetRequest {
                command: Rce::new(&rtk_delivery::BudgetCommand::ReconcileProvider {
                    ledger,
                    request,
                    report,
                })
                .unwrap(),
            })
            .await
    };
    let mut forged = report.clone();
    forged.statement.input_tokens = 0;
    assert!(matches!(
        reconcile(forged).await.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::PolicyDenied,
            ..
        }
    ));
    assert_eq!(provider.amounts().await, Some((0, maximum, maximum)));
    for _ in 0..2 {
        let charged = completed(reconcile(report.clone()).await).decode().unwrap();
        assert_eq!(
            (charged.settled, charged.disputed, charged.headroom),
            (62, 0, 10_000_000 - 62)
        );
    }
    assert_eq!(provider.amounts().await, Some((0, 62, 0)));
    assert_eq!(provider.fixture.api.completions(), vec![64]);
    provider.fixture.stop().await;
}

/// SEC-14.3-CREDENTIAL-PROXY (§14.3): a reservation settles on the usage the provider reported
/// to the custodian even when the use ledger cannot be published afterwards. The broker is
/// lost after the provider accepted the call; the custodian's authenticated answer still
/// carries the usage, and the call path settles on it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_call_settles_on_reported_usage_when_its_ledger_cannot_be_published_sqlite() {
    use rtk_testkit::credential_api::{COMPLETION_TOKENS, PROMPT_TOKENS};
    let mut provider = Provider::start(common::Backend::Sqlite).await;
    let broker = provider.fixture.broker.take();
    provider.fixture.api.hold_completion();
    let run = provider.start_run().await;
    provider.accepted().await;
    drop(broker);
    provider.fixture.api.release_completion();
    let usage = PROMPT_TOKENS + 10 * COMPLETION_TOKENS;
    assert_eq!(
        provider.settles_to((0, usage, 0)).await,
        Some((0, usage, 0)),
        "settled on the reported usage"
    );
    assert_eq!(provider.fixture.api.completions(), vec![64]);
    drop(run);
    provider.fixture.stop().await;
}

/// SEC-14.3-CREDENTIAL-PROXY (§14.3, spec 12 §4.3): a provider call the custodian refuses at
/// its own gate never reached the provider, so its reservation is released, not held at its
/// maximum as an ambiguous outcome. The bound use allows one call a minute: the second run is
/// refused by the custodian's rate limit, and the ledger keeps only the first call's usage.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_call_the_custodian_refuses_releases_its_reservation_sqlite() {
    use rtk_testkit::credential_api::{COMPLETION_TOKENS, PROMPT_TOKENS};
    let mut provider = Provider::with_rate(common::Backend::Sqlite, 1).await;
    let first = provider.run(true).await;
    let _: RunResult = serde_json::from_value(first["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("first provider call: {first}"));
    let usage = PROMPT_TOKENS + 10 * COMPLETION_TOKENS;
    assert_eq!(provider.amounts().await, Some((0, usage, 0)));
    let second = provider.run(true).await;
    assert_eq!(
        provider.fixture.api.completions(),
        vec![64],
        "the refused call never reached the provider: {second}"
    );
    assert_eq!(
        provider.settles_to((0, usage, 0)).await,
        Some((0, usage, 0)),
        "a refused call releases its reservation: {second}"
    );
    provider.fixture.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_call_reserves_its_maximum_and_settles_on_usage_sqlite() {
    provider_reservation(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_call_reserves_its_maximum_and_settles_on_usage_postgres() {
    provider_reservation(common::Backend::Postgres).await;
}

/// The cell init ships beside `rtkd`.
#[cfg(target_os = "linux")]
async fn build_cell_init() {
    tokio::task::spawn_blocking(|| {
        rtk_testkit::bin_path_with_features("rtk-custodian", "rtk-cell-init", &["cell-hypervisor"])
    })
    .await
    .unwrap();
}

/// What `rtk install` leaves behind for the cell init (§7.11, §20.1): the custodian uses one only
/// when the installation's release channel accepted its exact bytes. The daemon restarts to read it.
#[cfg(target_os = "linux")]
async fn accept_cell_init(fixture: &mut secret::Fixture) {
    use rtk_env::Clock;
    let init = fixture.daemon.executable().with_file_name("rtk-cell-init");
    let bytes = std::fs::read(init).unwrap();
    let records = fixture.daemon.state.path().join("cell-init");
    rtk_ipc::ensure_secure_socket_dir(&records).unwrap();
    let mut log =
        rtk_kt::RecordLog::open(release::ORIGIN.into(), rtk_kt::MemoryStore::new()).unwrap();
    let package = release::package(&mut log, 1, &bytes, None);
    rtk_kt::ReleaseChannel::open(records.join("release.db"), release::trust())
        .unwrap()
        .accept(&package.update, &bytes, rtk_env::SystemClock.now())
        .unwrap();
    fixture.restart(None).await;
}

/// The CPUs a `status` file's `Cpus_allowed_list` line names, such as `0-3,6`.
#[cfg(target_os = "linux")]
fn allowed_cpus(status: &str) -> Vec<usize> {
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .unwrap_or_default();
    let mut cpus = Vec::new();
    for range in list.trim().split(',').filter(|range| !range.is_empty()) {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        cpus.extend(first.parse::<usize>().unwrap()..=last.parse::<usize>().unwrap());
    }
    cpus
}

/// The operator provisions the veiled program, `bash` with its libraries, by its digest.
#[cfg(target_os = "linux")]
fn provision_bash(fixture: &secret::Fixture) -> String {
    let bash = std::fs::read("/usr/bin/bash").unwrap();
    let digest = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&bash));
    let program = fixture
        .daemon
        .state
        .path()
        .join("custodian/veiled")
        .join(&digest);
    std::fs::create_dir_all(&program).unwrap();
    std::fs::write(program.join("program"), &bash).unwrap();
    let listing = Command::new("/usr/bin/ldd")
        .arg("/usr/bin/bash")
        .output()
        .unwrap();
    for library in String::from_utf8(listing.stdout)
        .unwrap()
        .split_whitespace()
        .filter(|word| word.starts_with('/'))
    {
        let target = program.join(library.trim_start_matches('/'));
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::copy(library, target).unwrap();
    }
    digest
}

/// §7.11 "generate", §20.1: a generated value needs no ceremony unless its policy carries
/// controller grants (pass-through uses). A token whose only use is veiled is created by the
/// put itself, sequenced in its space, and used at once in a T-CELL cell, with no confirming
/// device involved.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_generated_secret_without_pass_through_uses_is_created_without_a_ceremony_sqlite() {
    build_cell_init().await;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture =
        secret::Fixture::with_features(common::Backend::Sqlite, &canary, TYPED_FEATURES).await;
    accept_cell_init(&mut fixture).await;
    let digest = provision_bash(&fixture);
    let (handle, created) = fixture
        .generate(
            serde_json::json!({"kind": "token", "bytes": 32}),
            None,
            |metadata| {
                metadata["policy"]["acknowledgments"] = serde_json::json!([]);
                metadata["policy"]["contained_uses"] = serde_json::json!([]);
                metadata["policy"]["veiled_uses"] = serde_json::json!([{
                    "form": {"kind": "env", "name": "API_TOKEN"},
                    "executable_digest": digest,
                    "arguments": ["-c", "test -n \"$API_TOKEN\" && echo 2"],
                    "alphabet_bits": 2
                }]);
            },
        )
        .await;
    let created = match created {
        Ok(created) => created,
        Err(_) if std::env::var_os("RTK_ALLOW_SKIP_KVM").is_some() => {
            eprintln!("T-CELL unavailable on this host; skipped");
            fixture.stop().await;
            return;
        }
        Err(proposal) => panic!("a ceremony was asked for: {proposal:?}"),
    };
    assert_eq!(created.secret.handle.decode().unwrap().id(), handle);
    assert_eq!(created.generation, rtk_types::Generation(1));
    assert_eq!(created.message.space, fixture.up.solo.space);
    let body = serde_json::json!({"use": "veiled-0", "parameters": {}}).to_string();
    let response = fixture
        .daemon
        .cli(
            &[
                "run",
                "--secret",
                &format!("V={handle}@veiled"),
                "--",
                "/usr/bin/sh",
                "-c",
                "curl --fail --silent --show-error --data \"$1\" \"$V\"",
                "tool",
                &body,
            ],
            None,
        )
        .await
        .1;
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("veiled run: {response}"));
    let answer: serde_json::Value = serde_json::from_str(result.output.trim()).unwrap();
    assert_eq!(
        answer,
        serde_json::json!({"symbol": 2}),
        "the generated value is in use"
    );
    fixture.stop().await;
}

/// SEC-7.11-CELL (T-CELL, veiled uses): a secret whose policy allows only veiled uses is mounted
/// as `<handle>@veiled`. The confined tool names a use; the custodian runs the operator-provisioned
/// program the policy names by digest in a fresh KVM cell with the value in its environment or on
/// its standard input, and the tool receives only the one charged symbol the program chose. The
/// value never reaches the tool or the endpoint, and the tool runs on no core of the cells'.
/// Needs a KVM host with QEMU; set `RTK_ALLOW_SKIP_KVM=1` to skip where T-CELL cannot be
/// constructed.
#[cfg(target_os = "linux")]
async fn veiled_run(backend: common::Backend) {
    build_cell_init().await;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let mut fixture = secret::Fixture::with_features(backend, &canary, TYPED_FEATURES).await;
    accept_cell_init(&mut fixture).await;
    let digest = provision_bash(&fixture);
    // Each program answers from the value: 2 when it starts with its first character, else 3.
    let first = char::from(canary.value()[0]);
    let veiled = |metadata: &mut serde_json::Value| {
        metadata["policy"]["acknowledgments"] = serde_json::json!([]);
        metadata["policy"]["contained_uses"] = serde_json::json!([]);
        metadata["policy"]["veiled_uses"] = serde_json::json!([
            {
                "form": {"kind": "env", "name": "API_TOKEN"},
                "executable_digest": digest,
                "arguments": ["-c", format!(r#"case "$API_TOKEN" in {first}*) echo 2;; *) echo 3;; esac"#)],
                "alphabet_bits": 2
            },
            {
                "form": {"kind": "stdin"},
                "executable_digest": digest,
                "arguments": ["-c", format!(r#"read -r v; case "$v" in {first}*) echo 3;; *) echo 2;; esac"#)],
                "alphabet_bits": 2
            }
        ]);
    };
    // Whether this host's custodian constructs T-CELL, as the daemon predicts it.
    let preview = completed(
        fixture
            .daemon
            .call::<ops::Preflight>(&PreflightRequest {
                action: PreflightAction::Secret(SecretPutRequest {
                    mint: None,
                    source: Default::default(),
                    metadata: serde_json::from_value(
                        fixture.metadata(canary.value().len(), veiled),
                    )
                    .unwrap(),
                    generate: None,
                    exchange: None,
                    rotates: None,
                }),
                cached_only: true,
            })
            .await,
    );
    if preview.secrets.iter().any(|secret| {
        secret.use_class == Some(rtk_types::UseClass::Veiled)
            && secret.outcome == Some(rtk_types::Outcome::CapabilityAbsent)
    }) {
        assert!(
            std::env::var_os("RTK_ALLOW_SKIP_KVM").is_some(),
            "this host cannot construct T-CELL (KVM, QEMU and a readable kernel image)"
        );
        eprintln!("T-CELL unavailable on this host; skipped");
        fixture.stop().await;
        return;
    }
    let (handle, proposal) = fixture.import_with(&canary, veiled).await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    let mount = format!("V={handle}@veiled");
    // §7.11 T-CELL: "L cells run on cores not shared with E cells." The custodian keeps for its
    // cells the physical core of the last CPU it may run on, every hardware thread of it; the
    // confined tool, an E cell, runs on every other core's threads.
    let host = allowed_cpus(&std::fs::read_to_string("/proc/self/status").unwrap());
    let last = host.last().unwrap();
    let l_core = allowed_cpus(&format!(
        "Cpus_allowed_list: {}",
        std::fs::read_to_string(format!(
            "/sys/devices/system/cpu/cpu{last}/topology/thread_siblings_list"
        ))
        .unwrap()
    ));
    let e_cpus: Vec<usize> = host
        .iter()
        .copied()
        .filter(|cpu| !l_core.contains(cpu))
        .collect();
    for (name, expected) in [("veiled-0", 2), ("veiled-1", 3)] {
        let body = serde_json::json!({"use": name, "parameters": {}}).to_string();
        let response = fixture
            .daemon
            .cli(
                &[
                    "run",
                    "--secret",
                    &mount,
                    "--",
                    "/usr/bin/sh",
                    "-c",
                    "curl --fail --silent --show-error --data \"$1\" \"$V\" && echo && grep Cpus_allowed_list: /proc/self/status",
                    "tool",
                    &body,
                ],
                None,
            )
            .await
            .1;
        let result: RunResult = serde_json::from_value(response["reply"]["result"].clone())
            .unwrap_or_else(|_| {
                panic!(
                    "veiled run: {response}; daemon diagnostics: {}",
                    String::from_utf8_lossy(&fixture.daemon.process.as_ref().unwrap().stderr())
                )
            });
        assert_eq!(result.exit, Some(0), "tool output: {}", result.output);
        let (answer, cores) = result.output.trim().split_once('\n').unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(answer).unwrap(),
            serde_json::json!({"symbol": expected}),
            "{name}"
        );
        assert_eq!(
            allowed_cpus(cores),
            e_cpus,
            "the confined tool stays off every hardware thread of the L cells' core"
        );
    }
    secret::scan_endpoint(
        &scanner,
        fixture.daemon.process.as_ref().unwrap().child.id(),
    );
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_veiled_use_runs_its_program_in_a_fresh_kvm_cell_sqlite() {
    veiled_run(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_veiled_use_runs_its_program_in_a_fresh_kvm_cell_postgres() {
    veiled_run(common::Backend::Postgres).await;
}

/// A4 (§7.11 bound uses): every operation of a mounted adapter that the policy allows is
/// reachable through one mount. With acme-http's `get_order` (E1) and `create_order` (E3,
/// journaled) allowed, the confined tool uses both and receives each projection, while
/// `verify_key_prefix`, which the creator did not allow, is refused in custody before the gate or
/// the destination sees it. The credential never reaches the endpoint.
#[cfg(target_os = "linux")]
async fn typed_operations(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let mut fixture = secret::Fixture::with_features(backend, &canary, TYPED_FEATURES).await;
    let endpoint_pid = fixture.daemon.process.as_ref().unwrap().child.id();
    let origin = fixture.api.origin();
    let destination = serde_json::json!({"kind": "origin", "origin": origin, "method": null, "path_prefix": null});
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            metadata["policy"]["contained_uses"] = serde_json::json!([]);
            metadata["policy"]["bound_uses"] = serde_json::json!([
                {
                    "adapter": "acme-http",
                    "operation": "get_order",
                    "parameters": {"order": {"kind": "text", "max_bytes": 32}},
                    "charged": false,
                    "twin": null,
                    "destination": destination,
                    "rate": {"uses": 10, "per": 60_000}
                },
                {
                    "adapter": "acme-http",
                    "operation": "create_order",
                    "parameters": {
                        "sku": {"kind": "text", "max_bytes": 32},
                        "quantity": {"kind": "integer", "min": 1, "max": 1000}
                    },
                    "charged": false,
                    "twin": null,
                    "destination": destination,
                    "rate": {"uses": 10, "per": 60_000}
                }
            ]);
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let mount = format!("ACME={handle}@acme-http");
    let bodies = [
        serde_json::json!({"use": "bound:acme-http:get_order", "parameters": {"order": "o1"}}),
        serde_json::json!({"use": "bound:acme-http:create_order",
                           "parameters": {"sku": "widget", "quantity": 2}}),
        serde_json::json!({"use": "bound:acme-http:verify_key_prefix",
                           "parameters": {"prefix": "ab"}}),
    ]
    .map(|body| body.to_string());
    let mut arguments = vec![
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        "for body; do curl --silent --show-error --data \"$body\" \"$ACME\"; printf '\\n'; done",
        "tool",
    ];
    arguments.extend(bodies.iter().map(String::as_str));
    let response = fixture.daemon.cli(&arguments, None).await.1;
    let result: RunResult = serde_json::from_value(response["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("typed operations run: {response}"));
    assert_eq!(result.exit, Some(0), "tool output: {}", result.output);
    let lines: Vec<&str> = result.output.lines().collect();
    assert_eq!(lines.len(), 3, "tool output: {}", result.output);
    let read: serde_json::Value = serde_json::from_str(lines[0])
        .unwrap_or_else(|_| panic!("the order projection: {}", result.output));
    assert_eq!(
        (&read["id"], &read["status"]),
        (&serde_json::json!("o1"), &serde_json::json!("paid"))
    );
    let created: serde_json::Value = serde_json::from_str(lines[1])
        .unwrap_or_else(|_| panic!("the creation projection: {}", result.output));
    assert_eq!(created["outcome"], "created");
    assert_eq!(lines[2], "secret-use-denied: outside adapter");
    assert_eq!(
        (fixture.api.authorized(), fixture.api.refused()),
        (2, 0),
        "the two allowed operations reached the API, the third nothing"
    );
    assert!(scanner.scan(result.output.as_bytes()).is_empty());
    secret::scan_endpoint(&scanner, endpoint_pid);
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_allowed_operation_of_a_mounted_adapter_is_reachable_sqlite() {
    typed_operations(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_allowed_operation_of_a_mounted_adapter_is_reachable_postgres() {
    typed_operations(common::Backend::Postgres).await;
}

/// A key in a SoftHSM token of this test's own, which a PIN opens.
#[cfg(target_os = "linux")]
struct Token {
    configuration: std::path::PathBuf,
    public_key: String,
    digest: String,
}
#[cfg(target_os = "linux")]
impl Token {
    const MODULE: &str = "/usr/lib/softhsm/libsofthsm2.so";
    /// `None` where this machine has no OpenSC or SoftHSM and may do without.
    fn create(state: &std::path::Path, pin: &str) -> Option<Self> {
        let present = ["/usr/bin/pkcs11-tool", Self::MODULE]
            .iter()
            .all(|path| std::path::Path::new(path).exists());
        if !present {
            assert!(
                std::env::var_os("RTK_ALLOW_SKIP_PKCS11").is_some_and(|value| value == "1"),
                "a device needs OpenSC and SoftHSM"
            );
            eprintln!("skipped: no OpenSC or SoftHSM on this host");
            return None;
        }
        let tokens = state.join("tokens");
        std::fs::create_dir(&tokens).unwrap();
        let configuration = state.join("softhsm2.conf");
        std::fs::write(
            &configuration,
            format!("directories.tokendir = {}\n", tokens.display()),
        )
        .unwrap();
        let tool = |arguments: &[&str]| {
            let run = std::process::Command::new("/usr/bin/pkcs11-tool")
                .args(["--module", Self::MODULE])
                .args(arguments)
                .env("SOFTHSM2_CONF", &configuration)
                .env("PIN", pin)
                .output()
                .unwrap();
            assert!(
                run.status.success(),
                "{}",
                String::from_utf8_lossy(&run.stderr)
            );
            run.stdout
        };
        tool(&[
            "--init-token",
            "--slot-index",
            "0",
            "--label",
            "card",
            "--so-pin",
            "env:PIN",
        ]);
        let on = ["--token-label", "card", "--login"];
        tool(
            &[
                &on[..],
                &["--init-pin", "--so-pin", "env:PIN", "--pin", "env:PIN"],
            ]
            .concat(),
        );
        tool(
            &[
                &on[..],
                &["--pin", "env:PIN", "--keypairgen", "--id", "0a"],
                &["--key-type", "EC:prime256v1", "--usage-sign"],
            ]
            .concat(),
        );
        // The key's own encoding ends with the point.
        let der = tool(&[
            "--token-label",
            "card",
            "--read-object",
            "--type",
            "pubkey",
            "--id",
            "0a",
        ]);
        let point =
            ssh_key::public::EcdsaPublicKey::from_sec1_bytes(&der[der.len() - 65..]).unwrap();
        Some(Self {
            configuration,
            public_key: ssh_key::PublicKey::from(ssh_key::public::KeyData::Ecdsa(point))
                .to_openssh()
                .unwrap(),
            digest: data_encoding::HEXLOWER
                .encode(&rtk_crypto::sha256(&std::fs::read(Self::MODULE).unwrap())),
        })
    }
}

/// §7.11 "Local-device adapters": the custodian opens a card with the PIN it holds, and the card's
/// own key signs a file, as `ssh-keygen` finds. The caller names neither the card nor the PIN. A
/// custodian whose operator allowed no such module sends the PIN nowhere, and a PIN the card
/// refused is not presented a second time.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_pin_lets_a_card_sign() {
    let mut random = [0; 8];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
    let digits: String = random
        .iter()
        .map(|byte| char::from(b'0' + byte % 10))
        .collect();
    let mut other = digits.clone().into_bytes();
    other[0] = b'0' + (other[0] - b'0' + 1) % 10;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::with_features(
        common::Backend::Sqlite,
        &canary,
        &["adapter-crypto", "adapter-pkcs11"],
    )
    .await;
    let state = fixture.daemon.state.path().to_owned();
    let Some(card) = Token::create(&state, &digits) else {
        fixture.stop().await;
        return;
    };
    let policy = |metadata: &mut serde_json::Value| {
        metadata["kind"] = "password".into();
        metadata["declared_entropy_bits"] = 20.into();
        metadata["policy"]["budget"] = serde_json::json!({"mode": "none"});
        metadata["policy"]["contained_uses"] = serde_json::json!([]);
        metadata["policy"]["bound_uses"] = serde_json::json!([{
            "adapter": "pkcs11",
            "operation": "sign",
            "parameters": {
                "namespace": {"kind": "enumeration", "values": ["file"]},
                "token": {"kind": "enumeration", "values": ["card"]},
                "key_id": {"kind": "enumeration", "values": ["0a"]},
                "public_key": {"kind": "enumeration", "values": [card.public_key]}
            },
            "charged": false,
            "twin": null,
            "destination": {"kind": "executable", "digest": card.digest, "arguments": []},
            "rate": {"uses": 10, "per": 60_000}
        }]);
    };
    let mut handles = Vec::new();
    for pin in [digits.as_bytes(), &other] {
        let (handle, proposal) = fixture.import_value(pin, policy).await;
        completed(
            fixture
                .daemon
                .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
                .await,
        );
        handles.push(handle);
    }
    let document = b"release notes";
    let sign = async |fixture: &secret::Fixture, handle, request| {
        fixture
            .daemon
            .call::<ops::SecretUse>(&SecretUseRequest {
                space: fixture.up.solo.space,
                request: rtk_types::RequestId::from_bytes([request; 16]),
                handle,
                use_name: "bound:pkcs11:sign".into(),
                args: serde_json::json!({
                    "parameters": {
                        "namespace": "file", "token": "card", "key_id": "0a",
                        "public_key": card.public_key,
                    },
                    "content_base64": data_encoding::BASE64.encode(document),
                }),
                deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                    .saturating_add(rtk_types::DurationMs::from_mins(1)),
            })
            .await
            .reply
    };
    let refused = sign(&fixture, handles[0], 60).await;
    assert!(
        matches!(
            refused,
            Reply::Reported {
                outcome: rtk_types::Outcome::CapabilityAbsent,
                ..
            }
        ),
        "no module is allowed yet: {refused:?}"
    );
    std::fs::write(
        state.join("custodian/custody-policy.json"),
        serde_json::json!({"devices": [Token::MODULE]}).to_string(),
    )
    .unwrap();
    assert!(card.configuration.exists());
    fixture.restart(None).await;

    let Reply::Completed { result, .. } = sign(&fixture, handles[0], 61).await else {
        panic!("the card signs");
    };
    let output = serde_json::to_value(&result.output).unwrap();
    let signature = output["signature"].as_str().unwrap();
    assert!(!output.to_string().contains(&digits));
    let work = rtk_testkit::private_tempdir().unwrap();
    std::fs::write(work.path().join("signature"), signature).unwrap();
    std::fs::write(
        work.path().join("allowed"),
        format!("card {}\n", card.public_key),
    )
    .unwrap();
    let verifies = |document: &[u8]| {
        use std::io::Write;
        let mut run = std::process::Command::new("ssh-keygen")
            .args(["-Y", "verify", "-f", "allowed", "-I", "card"])
            .args(["-n", "file", "-s", "signature"])
            .current_dir(work.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        run.stdin.take().unwrap().write_all(document).unwrap();
        run.wait().unwrap().success()
    };
    assert!(verifies(document), "OpenSSH accepts the card's signature");
    assert!(!verifies(b"other notes"));

    // The second time the card isn't asked, also after a restart: it would no longer be there to
    // answer.
    for request in [62, 63, 64] {
        if request == 64 {
            fixture.restart(None).await;
        }
        let refused = sign(&fixture, handles[1], request).await;
        assert!(
            matches!(
                refused,
                Reply::Reported {
                    outcome: rtk_types::Outcome::SecretUseDenied { .. },
                    ..
                }
            ),
            "{request}: {refused:?}"
        );
        let tokens = state.join("tokens");
        if tokens.exists() {
            std::fs::rename(&tokens, state.join("removed")).unwrap();
        }
    }
    fixture.stop().await;
}

/// §22.4, §25 D3. Until this build of an adapter is reviewed, its uses count as pass-through, which
/// neither a high-value secret nor a decryption key allows. Once it is, a high-value secret may
/// write through it on a grant that names the residual, and the handle keeps saying so. A
/// decryption key then only lacks a custodian on another machine.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reviewed_adapter_writes_with_a_high_value_secret_on_a_named_grant() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::with_features(
        common::Backend::Sqlite,
        &canary,
        &["adapter-crypto", "adapter-decrypt", "adapter-reference"],
    )
    .await;
    let origin = fixture.api.origin();
    let high_value = |metadata: &mut serde_json::Value| {
        metadata["policy"]["high_value"] = true.into();
        metadata["policy"]["acknowledgments"] = serde_json::json!([
            "acknowledged: reviewed-not-tested",
            "acknowledged: same-host-custody"
        ]);
        metadata["policy"]["contained_uses"] = serde_json::json!([]);
        metadata["policy"]["bound_uses"] = serde_json::json!([{
            "adapter": "acme-http",
            "operation": "set_enabled",
            "parameters": {"enabled": {"kind": "boolean"}},
            "charged": false,
            "twin": null,
            "destination": {"kind": "origin", "origin": origin, "method": null, "path_prefix": null},
            "rate": {"uses": 10, "per": 60_000}
        }]);
    };
    let decrypts = |metadata: &mut serde_json::Value| {
        metadata["kind"] = "decryption-key".into();
        metadata["policy"]["acknowledgments"] =
            serde_json::json!(["acknowledged: same-host-custody"]);
        metadata["policy"]["contained_uses"] = serde_json::json!([]);
        metadata["policy"]["bound_uses"] = serde_json::json!([{
            "adapter": "hpke-decrypt",
            "operation": "decrypt",
            "parameters": {},
            "charged": false,
            "twin": null,
            "destination": {"kind": "executable", "digest": "05".repeat(32), "arguments": []},
            "rate": {"uses": 10, "per": 60_000}
        }]);
    };
    for refused in [
        fixture.submit(canary.value(), high_value).await.1,
        fixture.submit(canary.value(), decrypts).await.1,
    ] {
        assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    }

    std::fs::write(
        fixture
            .daemon
            .state
            .path()
            .join("custodian/reviewed-adapters"),
        "acme-http\nhpke-decrypt\n",
    )
    .unwrap();
    fixture.restart(None).await;
    let refused = fixture.submit(canary.value(), decrypts).await.1;
    assert_eq!(
        refused["reply"]["outcome"], "unsupported-for-recipient",
        "{refused}"
    );

    let (handle, proposal) = fixture.import_with(&canary, high_value).await;
    let (text, digest) =
        rtkd_core::ops::secret::render_activation(&proposal, &fixture.grants(&proposal)).unwrap();
    assert!(text.contains(rtk_secrets::labels::WRITE_RESIDUAL), "{text}");
    let ungranted = secret::Fixture::crafted(
        &proposal,
        &fixture.keys.confirming_device,
        fixture.confirming,
        rtkd_core::ops::secret::render_activation(&proposal, &[])
            .unwrap()
            .1,
        rtk_proto::CeremonyChannel::SeparateDevice,
        rtk_proto::CeremonyDecision::Confirm,
        rtk_env::Clock::now(&rtk_env::SystemClock),
        &[],
    );
    assert_ne!(
        digest,
        ungranted
            .confirmation
            .as_ref()
            .unwrap()
            .decode()
            .unwrap()
            .statement
            .rendered,
        "what the person reads names the grant"
    );
    assert_eq!(
        confirm_refusal(&fixture, &ungranted).await,
        (
            rtk_types::Outcome::CeremonyRequired,
            Some("a controller's grant is required for each use that needs one".into())
        )
    );
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    let reply = fixture
        .daemon
        .call::<ops::SecretUse>(&SecretUseRequest {
            space: fixture.up.solo.space,
            request: rtk_types::RequestId::from_bytes([51; 16]),
            handle,
            use_name: "bound:acme-http:set_enabled".into(),
            args: serde_json::json!({"parameters": {"enabled": true}}),
            deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(rtk_types::DurationMs::from_mins(1)),
        })
        .await;
    let answer = completed(reply);
    assert_eq!(
        answer.use_class,
        rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra3)
    );
    assert_eq!((fixture.api.authorized(), fixture.api.refused()), (1, 0));
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await,
    );
    let shown = view.handle.decode().unwrap();
    assert!(
        shown
            .labels()
            .iter()
            .any(|label| label == rtk_secrets::labels::WRITE_RESIDUAL),
        "{:?}",
        shown.labels()
    );
    fixture.stop().await;
}

/// §7.11 relay: a relay that passes every check of the relayer still goes only to a principal of
/// the secret's own space, where the creator and recipients read its use ledger. The relayer
/// holds `secret:create` and `secret:share` there, and the creator's policy permits the target.
#[cfg(target_os = "linux")]
async fn relay_stays_in_the_secrets_space(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(backend, &canary).await;
    let space = completed(
        fixture
            .daemon
            .call::<ops::SpaceCreate>(&SpaceCreateRequest {
                external_rejoin: false,
                name: "relay team".into(),
                template: "template.team".parse().unwrap(),
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                required_capabilities: Vec::new(),
                required_proven: Vec::new(),
                keep_little: false,
                default_burn: None,
                retention: None,
                policy: None,
                profile: CryptoProfile::Standard,
                history_policy: HistoryPolicy::ReShare,
                archive_custodians: Vec::new(),
                witnesses: None,
                kt_max_staleness: None,
                verified_within: None,
            })
            .await,
    )
    .space;
    fixture
        .grant_own_rights(space, &["secret:create", "secret:share"])
        .await;
    let target = rtk_proto::RelayTarget::Principal(rtk_types::PrincipalId::from_bytes([64; 16]));
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            metadata["space"] = serde_json::json!(space);
            metadata["policy"]["relay_to"] = serde_json::json!([target.clone()]);
            metadata["policy"]["max_relay_depth"] = 1.into();
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let response = fixture
        .daemon
        .call::<ops::SecretRelay>(&SecretRelayRequest {
            relay: RelayInput {
                handle,
                to: target,
                uses: None,
                narrowing: None,
                request_id: rtk_types::RequestId::from_bytes([65; 16]),
            },
        })
        .await;
    assert!(
        matches!(
            response.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::NotAdmitted,
                ..
            }
        ),
        "target outside the space: {:?}",
        response.reply
    );
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_to_a_principal_outside_the_space_is_refused_sqlite() {
    relay_stays_in_the_secrets_space(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_to_a_principal_outside_the_space_is_refused_postgres() {
    relay_stays_in_the_secrets_space(common::Backend::Postgres).await;
}

/// A fixture holding an activated secret with a sequenced budget of `uses`.
#[cfg(target_os = "linux")]
async fn sequenced_fixture(
    backend: common::Backend,
    canary: &Canary,
    uses: u64,
    failpoints: Option<&str>,
) -> (secret::Fixture, rtk_types::SecretHandleId) {
    let fixture = secret::Fixture::with_failpoints(backend, canary, failpoints).await;
    let (handle, proposal) = fixture
        .import_with(canary, |metadata| {
            metadata["policy"]["budget"] = serde_json::json!({"mode": "sequenced", "uses": uses});
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    (fixture, handle)
}

/// §7.11 `sequenced`, §6.13 spend registers: each use first wins the next slot of the creating
/// space's spend register; the custodian's verified replay of the space survives a restart; the
/// count is exact; and a reservation composed by a caller is no spend-register write.
#[cfg(target_os = "linux")]
async fn sequenced_budget(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let (mut fixture, handle) = sequenced_fixture(backend, &canary, 2, None).await;
    let response = use_once(&fixture, handle).await;
    assert!(
        ran(&response),
        "first sequenced use: {response}; daemon diagnostics: {}",
        String::from_utf8_lossy(&fixture.daemon.process.as_ref().unwrap().stderr())
    );
    assert_eq!(fixture.api.authorized(), 1);
    // After a restart the custodian continues from the prefix it verified and anchored.
    fixture.restart(None).await;
    let response = use_once(&fixture, handle).await;
    assert!(ran(&response), "second sequenced use: {response}");
    assert_eq!(fixture.api.authorized(), 2);
    let response = use_once(&fixture, handle).await;
    assert_eq!(
        response["reply"]["outcome"], "secret-budget-exhausted",
        "third sequenced use: {response}"
    );
    assert_eq!(
        fixture.api.authorized(),
        2,
        "an exhausted register sends nothing"
    );
    let reserve = fixture
        .daemon
        .call::<ops::SecretReserve>(&SecretReserveRequest {
            reservation: rtk_proto::ReserveRequest {
                space: fixture.up.solo.space,
                register: format!("secret-spend/{handle}"),
                handle,
                slot: 2,
                uses: 1,
                if_seq: None,
            },
        })
        .await;
    assert!(
        matches!(
            reserve.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::PolicyDenied,
                ..
            }
        ),
        "caller reservation: {:?}",
        reserve.reply
    );
    secret::scan_endpoint(
        &scanner,
        fixture.daemon.process.as_ref().unwrap().child.id(),
    );
    fixture.stop().await;
}

/// AT-59, §7.11 "Budgets": a use that reserves its slot in the space's register tells the server
/// neither the secret's name, where it goes, how often it may be used nor its value.
#[cfg(target_os = "linux")]
async fn sequenced_and_silent(backend: common::Backend) {
    const USES: u64 = 9_131_772_555_331;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([Canary::new(canary.value().to_vec()).unwrap()]).unwrap();
    let (fixture, handle) = sequenced_fixture(backend, &canary, USES, None).await;
    let response = use_once(&fixture, handle).await;
    assert!(ran(&response), "{response}");
    let origin = fixture.api.origin();
    let address = origin.strip_prefix("https://").unwrap();
    let metadata = [
        b"pinned e2e credential".to_vec(),
        address.as_bytes().to_vec(),
        USES.to_string().into_bytes(),
        USES.to_be_bytes().to_vec(),
        (USES - 1).to_be_bytes().to_vec(),
    ];
    let metadata = CanaryScanner::new(metadata.map(|v| Canary::new(v).unwrap())).unwrap();
    nothing_leaked(fixture, scanner, metadata).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sequenced_use_tells_the_server_nothing_of_the_secret_sqlite() {
    sequenced_and_silent(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sequenced_use_tells_the_server_nothing_of_the_secret_postgres() {
    sequenced_and_silent(common::Backend::Postgres).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sequenced_budget_is_spent_only_through_won_reservations_sqlite() {
    sequenced_budget(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sequenced_budget_is_spent_only_through_won_reservations_postgres() {
    sequenced_budget(common::Backend::Postgres).await;
}

/// §7.11 `sequenced`: "A custodian that cannot reach the sequencer does not use the secret
/// (`secret-budget-unreachable`)." Here the reservation is never sequenced.
#[cfg(target_os = "linux")]
async fn sequenced_unreachable(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let (mut fixture, handle) =
        sequenced_fixture(backend, &canary, 2, Some("secret.reserve.publish=error")).await;
    let response = use_once(&fixture, handle).await;
    assert_eq!(
        response["reply"]["outcome"], "secret-budget-unreachable",
        "unreachable sequencer: {response}"
    );
    assert_eq!(
        fixture.api.authorized(),
        0,
        "nothing is sent without a won slot"
    );
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_sequencer_stops_sequenced_uses_sqlite() {
    sequenced_unreachable(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_sequencer_stops_sequenced_uses_postgres() {
    sequenced_unreachable(common::Backend::Postgres).await;
}

/// §7.11 "Budgets": without the server, a slice of a count can still be spent while what was read
/// of ended secrets is recent. A count that is kept in the space can't, and says so.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slice_is_spent_without_the_server_and_a_shared_count_is_not_sqlite() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture =
        secret::Fixture::with_features(common::Backend::Sqlite, &canary, TYPED_FEATURES).await;
    let mut keys = Vec::new();
    for budget in [
        serde_json::json!({"mode": "partitioned", "uses": 3, "slices": [{"recipient": fixture.up.principal, "size": 3}]}),
        serde_json::json!({"mode": "sequenced", "uses": 3}),
    ] {
        let (handle, proposal) = fixture
            .generate(
                serde_json::json!({"kind": "ed25519-signing-key"}),
                None,
                |metadata| {
                    jwt_signing(metadata);
                    metadata["policy"]["budget"] = budget;
                },
            )
            .await;
        let confirmation = fixture.confirm(&proposal.unwrap_err()).await;
        completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
        keys.push(handle);
    }
    // With the server there, both sign.
    for handle in &keys {
        sign_jwt(&fixture, *handle).await;
    }
    drop(fixture.broker.take());
    sign_jwt(&fixture, keys[0]).await;
    let mount = format!("JWT_GATE={}@jwt", keys[1]);
    let arguments = ["run", "--secret", &mount, "--", "/usr/bin/true"];
    let (_, response) = fixture.daemon.cli(&arguments, None).await;
    assert_eq!(
        response["reply"]["outcome"], "secret-budget-unreachable",
        "{response}"
    );
    // Started again without the server, the daemon knows of nothing that ended meanwhile (§4.6).
    fixture.daemon.restart().await;
    let mount = format!("JWT_GATE={}@jwt", keys[0]);
    let arguments = ["run", "--secret", &mount, "--", "/usr/bin/true"];
    let (_, response) = fixture.daemon.cli(&arguments, None).await;
    assert_eq!(
        response["reply"]["outcome"], "policy-input-stale",
        "{response}"
    );
    // The slice was spent all the same, and the refused run took nothing.
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle: keys[0] })
            .await,
    );
    assert_eq!(view.handle.decode().unwrap().budget_remaining(), Some(1));
    fixture.stop().await;
}

/// §7.11 `sequenced`, spec 07 §3.5: two uses race for the last slot. Each holds its signed
/// reservation a moment before publishing it, so both reserve against the same register state;
/// the space's order makes one the winner, and the other, learning that only from its
/// custodian's replay, finds the budget exhausted. Nothing is spent twice.
#[cfg(target_os = "linux")]
async fn sequenced_race(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let (mut fixture, handle) = sequenced_fixture(
        backend,
        &canary,
        1,
        Some("secret.reserve.publish=sleep(2000)"),
    )
    .await;
    let (first, second) = tokio::join!(use_once(&fixture, handle), use_once(&fixture, handle));
    let (won, lost) = match (ran(&first), ran(&second)) {
        (true, false) => (first, second),
        (false, true) => (second, first),
        _ => panic!("exactly one use wins the last slot: {first} / {second}"),
    };
    assert_eq!(won["reply"]["result"]["exit"], 0, "{won}");
    assert_eq!(
        lost["reply"]["outcome"], "secret-budget-exhausted",
        "the losing use: {lost}"
    );
    assert_eq!(fixture.api.authorized(), 1);
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_sequenced_slot_is_won_once_sqlite() {
    sequenced_race(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_sequenced_slot_is_won_once_postgres() {
    sequenced_race(common::Backend::Postgres).await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtk_run_secret_routes_only_to_the_pinned_api_sqlite() {
    run_secret(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtk_run_secret_routes_only_to_the_pinned_api_postgres() {
    run_secret(common::Backend::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_media_executables_require_a_control_bootstrap() {
    let captures = tempfile::tempdir().unwrap();
    for name in ["rtk-calls-media", "rtk-forwarder"] {
        let binary = support::binary("rtk-calls", name).await;
        // Only `--control SOCKET UID` starts a component; the retired test entry point with a
        // complete argument list reaches no socket.
        for args in [
            Vec::new(),
            vec!["--media-test"],
            vec!["--synthetic-test"],
            vec!["--media-test", "/nonexistent/control.sock", "0"],
        ] {
            let mut command = Command::new(&binary);
            command.args(args).env_clear();
            let mut process = Process::spawn(command, captures.path(), name);
            drop(process.child.stdin.take());
            assert!(!process.wait().await.success());
            assert!(process.stdout().is_empty());
            assert_eq!(
                String::from_utf8(process.stderr()).unwrap().trim(),
                "malformed: malformed call input"
            );
        }
    }
}

async fn bootstrap_boundary(boundary: &str) {
    use std::io::Write;
    let state = tempfile::tempdir().unwrap();
    let binary = support::binary("rtkd", "rtkd").await;
    let mut command = rtk_testkit::crash_command(binary);
    command
        .args(["run", "--state-dir"])
        .arg(state.path())
        .arg("--token-stdin")
        .env_clear()
        .env("RTK_FAILPOINTS", format!("{boundary}=crash"));
    let mut process = Process::spawn(command, &state.path().join("captures"), "bootstrap-crash");
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
    process
        .child
        .stdin
        .take()
        .unwrap()
        .write_all(&*seed)
        .unwrap();
    assert!(!process.wait().await.success());
    assert!(
        String::from_utf8_lossy(&process.stderr())
            .contains(&format!("rtk failpoint {boundary}: crash")),
        "requested endpoint boundary was reached"
    );
    drop(process);
    let daemon = Daemon::resume(state).await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    assert!(up.embedded_broker);
    assert_eq!(up.classes.custodian, rtk_types::CustodianClass::Sc3);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_bootstrap_restarts_before_endpoint_commit() {
    bootstrap_boundary("endpoint.before_commit").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_bootstrap_restarts_after_endpoint_commit() {
    bootstrap_boundary("endpoint.after_commit").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_bootstrap_restarts_after_key_persistence() {
    bootstrap_boundary("endpoint.created_keys").await;
}

/// §7.11 S1 carry requires both the right to share and the creator's
/// permission to forward. This generated secret carries no onward grant.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_secret_is_forwarded_to_no_other_space_sqlite() {
    build_cell_init().await;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    accept_cell_init(&mut fixture).await;
    let space = completed(
        fixture
            .daemon
            .call::<ops::SpaceCreate>(&SpaceCreateRequest {
                external_rejoin: false,
                name: "carry team".into(),
                template: "template.team".parse().unwrap(),
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                required_capabilities: Vec::new(),
                required_proven: Vec::new(),
                keep_little: false,
                default_burn: None,
                retention: None,
                policy: None,
                profile: CryptoProfile::Standard,
                history_policy: HistoryPolicy::ReShare,
                archive_custodians: Vec::new(),
                witnesses: None,
                kt_max_staleness: None,
                verified_within: None,
            })
            .await,
    )
    .space;
    fixture.grant_own_rights(space, &["secret:create"]).await;
    let digest = provision_bash(&fixture);
    let (_, created) = fixture
        .generate(
            serde_json::json!({"kind": "token", "bytes": 32}),
            None,
            |metadata| {
                metadata["space"] = serde_json::json!(space);
                metadata["policy"]["acknowledgments"] = serde_json::json!([]);
                metadata["policy"]["contained_uses"] = serde_json::json!([]);
                metadata["policy"]["veiled_uses"] = serde_json::json!([{
                    "form": {"kind": "env", "name": "API_TOKEN"},
                    "executable_digest": digest,
                    "arguments": ["-c", "echo 2"],
                    "alphabet_bits": 2
                }]);
            },
        )
        .await;
    let source = match created {
        Ok(created) => created.message,
        Err(_) if std::env::var_os("RTK_ALLOW_SKIP_KVM").is_some() => {
            eprintln!("T-CELL unavailable on this host; skipped");
            fixture.stop().await;
            return;
        }
        Err(proposal) => panic!("a ceremony was asked for: {proposal:?}"),
    };
    assert_eq!(source.space, space);
    let target = fixture.up.solo.space;
    let forward = serde_json::json!({"message": source, "space": target}).to_string();
    for may_share in [false, true] {
        if may_share {
            fixture.grant_own_rights(space, &["secret:share"]).await;
        }
        let (_, refused) = fixture
            .daemon
            .cli(&["secret", "forward", "--args", &forward], None)
            .await;
        assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    }
    fixture.stop().await;
}

/// Stream `body` to a custodian handoff the daemon issued, as `rtk` does, and read its answer.
#[cfg(target_os = "linux")]
async fn hand_off(
    plan: &SecretIngestPlan,
    route: &str,
    body: &[u8],
) -> rtk_custodian::protocol::IngestAnswer {
    use http_body_util::BodyExt;
    let socket = Path::new(&plan.custodian_socket);
    let token = std::fs::read_to_string(socket.with_extension("token")).unwrap();
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = http::Request::builder()
        .method("PUT")
        .uri(format!("/v1/{route}/{}", plan.request))
        .header(http::header::HOST, "localhost")
        .header(http::header::AUTHORIZATION, token.trim())
        .body(http_body_util::Full::new(
            hyper::body::Bytes::copy_from_slice(body),
        ))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let answer = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&answer).unwrap()
}

#[cfg(target_os = "linux")]
fn code_of(written: &str) -> rtk_identity::RecoveryCode {
    let code = rtkd_core::recovery::typed(written).unwrap();
    rtk_identity::RecoveryCode::from_bytes(code.as_ref()).unwrap()
}

/// What `secret backup` is asked for, with what the recovery code `written` says it seals to.
#[cfg(target_os = "linux")]
fn custody_backup(principal: rtk_types::PrincipalId, written: &str, declaration: &str) -> String {
    let named = code_of(written).bind_backup_key(principal).unwrap();
    serde_json::json!({
        "recovery_key": rtk_api::dto::Rce::new(&named).unwrap(),
        "declaration": declaration,
    })
    .to_string()
}

/// The key of the custody backup in `reply`, as the holder of the recovery code `written` unwraps it.
#[cfg(target_os = "linux")]
fn custody_key(reply: &serde_json::Value, written: &str) -> zeroize::Zeroizing<[u8; 32]> {
    let backup: rtk_api::dto::Rce<rtk_proto::CustodyBackup> =
        serde_json::from_value(reply["reply"]["result"]["backup"].clone()).unwrap();
    let code = code_of(written);
    rtk_custodian::backup::unwrap_key(&backup.decode().unwrap(), &code.backup_key()).unwrap()
}

/// §7.11 "Backups": a restore replaces the custodian's whole store, so it goes only into a
/// custodian that holds no secret, and nothing is accepted after that check. An upload through
/// an import handoff the daemon issued before the restore is refused (`target-unavailable`), not
/// accepted into the store about to be replaced and lost with it. Once the restarted custodian
/// has adopted the restore, it takes imports again.
#[cfg(target_os = "linux")]
async fn restore_takes_no_secret_before_it_replaces_the_store(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(backend, &canary).await;
    // An import handoff, issued and not used yet.
    let issued = completed(
        fixture
            .daemon
            .call::<ops::SecretPut>(&SecretPutRequest {
                mint: None,
                source: Default::default(),
                metadata: serde_json::from_value(fixture.metadata(canary.value().len(), |_| {}))
                    .unwrap(),
                generate: None,
                exchange: None,
                rotates: None,
            })
            .await,
    );
    let SecretPutResult::Handoff(import) = issued else {
        panic!("an import is handed off to the custodian: {issued:?}");
    };
    // The opted-in backup of the empty custodian, and the handoff of its restore.
    let arguments = custody_backup(
        fixture.up.principal,
        fixture.phone.code(),
        rtk_custodian::keys::BACKUP_DECLARATION,
    );
    let (status, backup) = fixture
        .daemon
        .cli(&["secret", "backup", "--args", &arguments], None)
        .await;
    assert!(status.success(), "backup: {backup}");
    let restore = completed(
        fixture
            .daemon
            .call::<ops::SecretRestore>(
                &serde_json::from_value(
                    serde_json::json!({"backup": backup["reply"]["result"]["backup"]}),
                )
                .unwrap(),
            )
            .await,
    );
    // The custodian, empty, takes the restore; then the import handoff carries a value at once.
    let key = custody_key(&backup, fixture.phone.code());
    let restored = hand_off(&restore, "restores", key.as_ref()).await;
    assert!(
        matches!(
            restored,
            rtk_custodian::protocol::IngestAnswer::Restored { .. }
        ),
        "{restored:?}"
    );
    let late = hand_off(&import, "imports", canary.value()).await;
    assert_eq!(
        late,
        rtk_custodian::protocol::IngestAnswer::Refused(rtk_types::Outcome::TargetUnavailable),
        "no secret is accepted into a store a restore replaces"
    );
    // The custodian restarts with the restored store, holding nothing, and imports again.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        if let Some(held) = listed(&fixture).await {
            assert!(held.is_empty(), "{held:?}");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the custodian restarts"
        );
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    fixture.import(&canary).await;
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custody_restore_takes_no_secret_before_it_replaces_the_store_sqlite() {
    restore_takes_no_secret_before_it_replaces_the_store(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custody_restore_takes_no_secret_before_it_replaces_the_store_postgres() {
    restore_takes_no_secret_before_it_replaces_the_store(common::Backend::Postgres).await;
}

/// The handles `secret.list` shows, or none while the custodian is restarting.
#[cfg(target_os = "linux")]
async fn listed(fixture: &secret::Fixture) -> Option<Vec<rtk_types::SecretHandleId>> {
    let response = fixture
        .daemon
        .call::<ops::SecretList>(&PageRequest {
            space: None,
            cursor: None,
            limit: 10,
        })
        .await;
    match response.reply {
        Reply::Completed { result } => Some(
            result
                .items
                .iter()
                .map(|view| view.handle.decode().unwrap().id())
                .collect(),
        ),
        _ => None,
    }
}

/// §7.9 "Endpoint backups", §7.11 "Backups": custodian keys are backed up only on the user's
/// opt-in, wrapped under the recovery key, and the backup shows in the plaintext declaration as
/// "secret custody backup"; a secret carrying a partitioned budget slice is never backed up, so
/// a restore cannot re-spend uses. The backup crosses the API as ciphertext only. After the
/// custodian is lost, the restore goes into the new, empty custodian with the recovery key
/// streamed straight to it: the restored custodian holds and uses the backed-up secret again,
/// never accepts the left-out partitioned one, and takes no second restore.
#[cfg(target_os = "linux")]
async fn custody_backup_restores_a_lost_custodian(backend: common::Backend) {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let other = Canary::generate(&mut rand_core::OsRng);
    let scanner = CanaryScanner::new([
        Canary::new(canary.value().to_vec()).unwrap(),
        Canary::new(other.value().to_vec()).unwrap(),
    ])
    .unwrap();
    let mut fixture = secret::Fixture::new(backend, &canary).await;
    // Hold one of each budget mode. The sequenced count can change after the backup.
    let (counted, proposal) = fixture
        .import_with(&canary, |metadata| {
            metadata["policy"]["budget"] = serde_json::json!({"mode": "sequenced", "uses": 2});
        })
        .await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    assert!(ran(&use_once(&fixture, counted).await));
    let (kept, proposal) = fixture
        .import_with(&canary, |metadata| {
            metadata["policy"]["budget"] = serde_json::json!({"mode": "none"});
        })
        .await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    let (sliced, proposal) = fixture.import_value(other.value(), |_| {}).await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    assert!(ran(&use_once(&fixture, kept).await));
    use_once(&fixture, sliced).await;
    let mut held = listed(&fixture).await.unwrap();
    held.sort();
    let mut both = vec![kept, sliced, counted];
    both.sort();
    assert_eq!(held, both);
    let (principal, code) = (fixture.up.principal, fixture.phone.code().to_owned());
    let backup = |declaration: &str| custody_backup(principal, &code, declaration);
    // Nobody can have it sealed to a recovery code of their own.
    let thief = rtk_identity::RecoveryCode::generate(&mut rand_core::OsRng);
    let forged = serde_json::json!({
        "recovery_key": rtk_api::dto::Rce::new(
            &thief.bind_backup_key(fixture.up.principal).unwrap()
        )
        .unwrap(),
        "declaration": rtk_custodian::keys::BACKUP_DECLARATION,
    })
    .to_string();
    let (_, refused) = fixture
        .daemon
        .cli(&["secret", "backup", "--args", &forged], None)
        .await;
    assert_eq!(
        refused["reply"]["outcome"], "signature-invalid",
        "{refused}"
    );
    // Without the opt-in declaration, word for word, nothing is backed up.
    let (_, refused) = fixture
        .daemon
        .cli(
            &["secret", "backup", "--args", &backup("back up my keys")],
            None,
        )
        .await;
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    let (status, response) = fixture
        .daemon
        .cli(
            &[
                "secret",
                "backup",
                "--args",
                &backup(rtk_custodian::keys::BACKUP_DECLARATION),
            ],
            None,
        )
        .await;
    assert!(status.success(), "backup: {response}");
    let view: SecretBackupView =
        serde_json::from_value(response["reply"]["result"].clone()).unwrap();
    assert_eq!(view.included_principals, vec![principal]);
    assert_eq!(
        view.omitted_principals,
        vec![principal],
        "the same person also has a partitioned slice"
    );
    let mut backed_up = vec![kept, counted];
    backed_up.sort();
    let mut included = view.secrets;
    included.sort();
    assert_eq!(included, backed_up, "the partitioned secret is left out");
    assert!(
        scanner.scan(response.to_string().as_bytes()).is_empty(),
        "the backup crosses the API as ciphertext only"
    );
    let inventory = completed(
        fixture
            .daemon
            .call::<ops::SpaceInventory>(&SpaceRequest {
                space: fixture.up.solo.space,
            })
            .await,
    );
    assert!(
        inventory
            .declared_destinations
            .contains("secret custody backup"),
        "{}",
        inventory.declared_destinations
    );
    // §7.10: the space's disclosure ledger records the backup the user opted into.
    assert!(
        inventory.exported_objects.contains("1 backup"),
        "the backup is in the disclosure ledger: {}",
        inventory.exported_objects
    );
    assert!(ran(&use_once(&fixture, counted).await));
    // The custodian is lost: its store, and with it its identity, is gone. The endpoint stays.
    drop(fixture.daemon.process.take());
    let custodian = fixture.daemon.state.path().join("custodian");
    for name in ["custodian.db", "custodian.db-wal", "custodian.db-shm"] {
        let _ = std::fs::remove_file(custodian.join(name));
    }
    let provision: rtkd_core::custody::NetworkProvision = rtk_codec::from_slice(
        &std::fs::read(fixture.daemon.state.path().join("custodian-network.rce")).unwrap(),
    )
    .unwrap();
    if let Some(database) = &provision.postgres {
        let (client, connection) =
            tokio_postgres::connect(&database.connection, tokio_postgres::NoTls)
                .await
                .unwrap();
        tokio::spawn(connection);
        client
            .batch_execute(
                "DROP TABLE custodian_records, custodian_head, custodian_verifier, custodian_seeds",
            )
            .await
            .unwrap();
    }
    fixture.restart(None).await;
    assert_eq!(
        listed(&fixture).await,
        Some(Vec::new()),
        "a new, empty custodian"
    );
    assert!(
        !ran(&use_once(&fixture, kept).await),
        "sealed to the lost custodian"
    );
    let files = tempfile::tempdir().unwrap();
    let backup_file = files.path().join("backup");
    std::fs::write(
        &backup_file,
        response["reply"]["result"]["backup"].as_str().unwrap(),
    )
    .unwrap();
    let restore = |key: &[u8; 32]| {
        let key_file = files.path().join("key");
        std::fs::write(&key_file, key).unwrap();
        let fixture = &fixture;
        let backup_file = backup_file.clone();
        async move {
            fixture
                .daemon
                .cli(
                    &[
                        "secret",
                        "restore",
                        "--backup",
                        backup_file.to_str().unwrap(),
                        "--key-file",
                        key_file.to_str().unwrap(),
                    ],
                    None,
                )
                .await
                .1
        }
    };
    // Another key opens nothing. The person's recovery code gives the right one.
    let wrong = restore(&[7; 32]).await;
    assert_eq!(wrong["reply"]["outcome"], "decrypt-failed", "{wrong}");
    let key = custody_key(&response, &code);
    let restored = restore(&key).await;
    assert_eq!(restored["reply"]["status"], "completed", "{restored}");
    assert!(restored["reply"]["result"]["restored_custodian"].is_string());
    // The custodian restarts with the restored identity and holds the backed-up secret only.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let held = loop {
        if let Some(held) = listed(&fixture).await
            && !held.is_empty()
        {
            break held;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the custodian restarts"
        );
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    };
    let mut held = held;
    held.sort();
    assert_eq!(held, backed_up);
    for handle in [counted, sliced] {
        let view = completed(
            fixture
                .daemon
                .call::<ops::SecretGet>(&SecretRequest { handle })
                .await,
        );
        let shown = view.handle.decode().unwrap();
        assert_eq!(shown.budget_remaining(), None);
        assert!(
            shown
                .labels()
                .iter()
                .any(|line| line.contains("remaining uses not known"))
        );
    }
    let refused = use_once(&fixture, counted).await;
    assert_eq!(
        refused["reply"]["outcome"], "secret-budget-exhausted",
        "{refused}"
    );
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle: counted })
            .await,
    );
    assert_eq!(view.handle.decode().unwrap().budget_remaining(), Some(0));
    let response = use_once(&fixture, kept).await;
    assert!(
        ran(&response),
        "the restored secret is used again: {response}"
    );
    // The left-out partitioned secret is never accepted again: no restore re-spends its count.
    use_once(&fixture, sliced).await;
    let mut held = listed(&fixture).await.unwrap();
    held.sort();
    assert_eq!(held, backed_up);
    // A custodian that holds a secret takes no restore.
    let again = restore(&key).await;
    assert_eq!(again["reply"]["outcome"], "policy-denied", "{again}");
    secret::scan_endpoint(
        &scanner,
        fixture.daemon.process.as_ref().unwrap().child.id(),
    );
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opted_in_custody_backup_restores_a_lost_custodian_without_partitioned_slices_sqlite() {
    custody_backup_restores_a_lost_custodian(common::Backend::Sqlite).await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opted_in_custody_backup_restores_a_lost_custodian_without_partitioned_slices_postgres()
{
    custody_backup_restores_a_lost_custodian(common::Backend::Postgres).await;
}

/// PC-45 (§7.11): a contained use hands an agent the means to read the value, which its creator has to
/// acknowledge. The same import with the acknowledgment waits for its activation.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_gets_no_contained_use_without_its_creators_acknowledgment() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (_, agent) = fixture.daemon.cli(&["--agent", "worker", "up"], None).await;
    let agent = &agent["reply"]["result"];
    for (acknowledgments, expected) in [
        (serde_json::json!([]), "policy-denied"),
        (
            serde_json::json!(["acknowledged: reveal-equivalent"]),
            "imported, pending-activation",
        ),
    ] {
        let metadata = fixture.metadata(canary.value().len(), |metadata| {
            metadata["space"] = agent["solo"]["space"].clone();
            metadata["recipients"] = serde_json::json!([agent["principal"]]);
            metadata["policy"]["budget"] = serde_json::json!({"mode": "none"});
            metadata["policy"]["acknowledgments"] = acknowledgments.clone();
        });
        let metadata = metadata.to_string();
        let words = [
            "--agent",
            "worker",
            "secret",
            "put",
            "--metadata",
            &metadata,
        ];
        let (_, response) = fixture.daemon.cli(&words, Some(canary.value())).await;
        assert_eq!(
            response["reply"]["outcome"], expected,
            "{acknowledgments}: {response}"
        );
    }
    fixture.stop().await;
}

/// §6.15, §12.6: a `swarm` takes S2 secrets for X2 members only, and an agent whose tools run beside
/// its shell declares X1: its secret is refused before it is stored. A creator may set the minimum
/// aside. The contained use then still waits until the member's authority names it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swarm_keeps_secrets_from_unconfined_agents_until_its_creator_allows_them() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Swarm).policy;
    policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    let swarm = async |fixture: &secret::Fixture, policy: &rtk_policy::TemplatePolicy| {
        let created = fixture
            .daemon
            .call::<ops::SpaceCreate>(&SpaceCreateRequest {
                external_rejoin: false,
                name: "crawl".into(),
                template: "template.swarm".parse().unwrap(),
                confidentiality: policy.confidentiality,
                discoverability: policy.discoverability,
                required_capabilities: Vec::new(),
                required_proven: Vec::new(),
                keep_little: false,
                default_burn: None,
                retention: None,
                policy: Some(policy.clone()),
                profile: Default::default(),
                history_policy: Default::default(),
                archive_custodians: Vec::new(),
                witnesses: None,
                kt_max_staleness: None,
                verified_within: None,
            })
            .await;
        completed(created).space
    };
    let strict = swarm(&fixture, &policy).await;
    fixture
        .grant_own_rights(strict, &["secret:create", "secret:use"])
        .await;
    let (_, refused) = fixture
        .submit(canary.value(), |metadata| {
            metadata["space"] = serde_json::json!(strict);
        })
        .await;
    assert_eq!(
        refused["reply"]["outcome"], "unsupported-for-recipient",
        "{refused}"
    );

    policy.min_s2_enforcement = None;
    let space = swarm(&fixture, &policy).await;
    fixture
        .grant_own_rights(space, &["secret:create", "secret:use"])
        .await;
    let (_, reviewer) = fixture
        .daemon
        .cli(&["--agent", "reviewer", "up"], None)
        .await;
    let principal = reviewer["reply"]["result"]["principal"].as_str().unwrap();
    let (_, invited) = fixture
        .daemon
        .cli(&["invite", &space.to_string(), principal], None)
        .await;
    assert_eq!(invited["reply"]["result"]["accepted"], true, "{invited}");
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            metadata["space"] = serde_json::json!(space);
        })
        .await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let origin = fixture.api.origin();
    let mount = format!("CREDENTIAL={handle}@{origin}");
    let url = format!("{origin}/resource");
    let arguments = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1\"",
        "tool",
        &url,
    ];
    let (_, unnamed) = fixture.daemon.cli(&arguments, None).await;
    assert_eq!(unnamed["reply"]["outcome"], "policy-denied", "{unnamed}");
    assert_eq!(fixture.api.authorized() + fixture.api.refused(), 0);

    let view = async |fixture: &secret::Fixture| {
        completed(
            fixture
                .daemon
                .call::<ops::AuthorityGet>(&AuthorityRequest {
                    space,
                    principal: fixture.up.principal,
                    operation: None,
                    thread: None,
                })
                .await,
        )
    };
    let held = view(&fixture).await;
    let mut authority = held.stated;
    authority.contained_secret_uses = vec!["contained-0".into()];
    let answer = fixture
        .daemon
        .call::<ops::AuthoritySet>(&AuthoritySetRequest {
            space,
            principal: fixture.up.principal,
            if_generation: held.policy_generation,
            authority: authority.clone(),
        })
        .await;
    tokio::time::timeout(support::WAIT, async {
        while view(&fixture).await.stated != authority {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the use is named: {answer:?}"));

    // Naming the use does not waive the swarm's E3 approval.
    let approve = async {
        let question = loop {
            let (_, inbox) = fixture
                .daemon
                .cli(&["--agent", "reviewer", "inbox"], None)
                .await;
            if let Some(row) = inbox["reply"]["result"]["messages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| {
                    row["kind"] == "approval-request" && row["content"]["operation"] == "secret.use"
                })
            {
                break row["message"].clone();
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        };
        assert_eq!(fixture.api.authorized(), 0);
        let decision = serde_json::json!({"message": question, "decision": "approve"}).to_string();
        let (_, answer) = fixture
            .daemon
            .cli(
                &[
                    "--agent", "reviewer", "approval", "decide", "--args", &decision,
                ],
                None,
            )
            .await;
        assert_eq!(answer["reply"]["outcome"], "durably-queued", "{answer}");
    };
    let ((_, response), approved) = tokio::join!(
        fixture.daemon.cli(&arguments, None),
        tokio::time::timeout(support::WAIT, approve)
    );
    approved.unwrap();
    let run: RunResult = serde_json::from_value(response["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("a confined tool: {response}"));
    assert_eq!(run.enforcement, rtk_types::EnforcementClass::X2);
    assert_eq!(run.exit, Some(0), "tool output: {}", run.output);
    assert!(run.output.contains("{\"authorized\":true}"));
    assert_eq!((fixture.api.authorized(), fixture.api.refused()), (1, 0));
    fixture.stop().await;
}

#[cfg(target_os = "linux")]
#[path = "support/verifier_sets.rs"]
mod verifier_sets;

/// §§7.11, 8.5, 20.1. The put, the other device and the installed handle agree
/// even when the requested lifetime exceeds the space's ceiling.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_put_and_confirmation_show_the_spaces_earlier_deadline() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let space = fixture.up.solo.space;
    let (runtime, client) = fixture.offline().await;
    let ceiling = rtk_types::DurationMs::from_days(7);
    client.refresh_authority().await.unwrap();
    let base = runtime
        .endpoint()
        .space_info(space)
        .await
        .unwrap()
        .policy_generation;
    let (outbox, _) = runtime
        .endpoint()
        .change_space_policy(
            space,
            base,
            rtk_sdk::space_management::PolicyChange {
                retention: Some(
                    rtk_types::RetentionClass::new(rtk_types::DurationMs::ZERO, Some(ceiling))
                        .unwrap(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(outbox, support::WAIT).await.unwrap();
    fixture.online(runtime, client).await;

    let (_, response) = fixture.submit(canary.value(), |_| {}).await;
    let (handle, proposal) = fixture.proposal(&response).await;
    let deadline = proposal.created_at.saturating_add(ceiling);
    let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    assert_eq!(policy.expires, deadline);
    let (rendered, _) = rtkd_core::ops::secret::render_activation(&proposal, &[]).unwrap();
    for shown in [
        response["reply"]["reason"].as_str().unwrap(),
        rendered.as_str(),
    ] {
        assert!(shown.contains(&deadline.rfc3339()));
        assert!(shown.contains("retention"));
        assert!(shown.contains("from proposal creation"));
    }
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let view = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await,
    );
    assert_eq!(view.handle.decode().unwrap().expiry(), deadline);
    fixture.stop().await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custody_outage_does_not_stop_messages_and_recovers() {
    let state = tempfile::tempdir().unwrap();
    let broken = state.path().join("custodian-network.rce");
    std::fs::create_dir(&broken).unwrap();
    let binary = support::binary("rtkd", "rtkd").await;
    let daemon = Daemon::launch_local(state, binary, None, false).await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let (_, report) = daemon.cli(&["doctor"], None).await;
    let why = report["reply"]["result"]["secrets_unavailable"]
        .as_str()
        .unwrap();
    assert!(why.contains("custodian"), "{why}");
    assert!(
        String::from_utf8_lossy(&daemon.process.as_ref().unwrap().stderr())
            .contains("secrets unavailable")
    );
    let space = up.solo.space.to_string();
    let (_, sent) = daemon
        .cli(
            &["send", "--space", &space, "--text", "still sending"],
            None,
        )
        .await;
    assert!(
        sent["reply"]["status"] == "completed" || sent["reply"]["outcome"] == "durably-queued",
        "{sent}"
    );
    tokio::time::timeout(support::WAIT, async {
        loop {
            let found = completed(
                daemon
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(up.solo.space),
                        query: "still sending".into(),
                        page: PageRequest {
                            space: Some(up.solo.space),
                            limit: 10,
                            cursor: None,
                        },
                    })
                    .await,
            );
            if found
                .items
                .iter()
                .any(|item| item.text.as_deref() == Some("still sending"))
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("message sequenced while the custodian was down");
    std::fs::remove_dir(broken).unwrap();
    tokio::time::timeout(support::WAIT, async {
        loop {
            let (_, status) = daemon.cli(&["doctor"], None).await;
            if status["reply"]["status"] == "completed"
                && status["reply"]["result"]["secrets_unavailable"].is_null()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    })
    .await
    .unwrap();
    completed(
        daemon
            .call::<ops::CustodianGet>(&CustodianKeyRequest::default())
            .await,
    );
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custody_leftovers_are_removed_at_restart_and_end() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    let directory = fixture.daemon.state.path().join("secret-policies");
    let record = directory.join(format!("{}.rce", handle.to_bare_string()));
    let leftover = || {
        let (_, path) = tempfile::NamedTempFile::new_in(&directory)
            .unwrap()
            .keep()
            .unwrap();
        std::fs::copy(&record, &path).unwrap();
        path
    };
    let unrelated = directory.join(".tmp-not-a-record");
    std::fs::write(&unrelated, []).unwrap();
    let first = leftover();
    fixture.restart(None).await;
    assert!(!first.exists());
    let second = leftover();
    completed(
        fixture
            .daemon
            .call::<ops::SecretRevoke>(&SecretRequest { handle })
            .await,
    );
    assert!(!second.exists());
    assert!(record.exists() && unrelated.exists());
    fixture.stop().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custody_backup_names_unreadable_records_and_keeps_the_rest() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture
        .import_with(&canary, |metadata| {
            metadata["policy"]["budget"] = serde_json::json!({"mode": "none"});
        })
        .await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    assert!(ran(&use_once(&fixture, handle).await));
    let damaged = rtk_types::SecretHandleId::from_bytes([19; 16]);
    let path = fixture
        .daemon
        .state
        .path()
        .join("secret-policies")
        .join(format!("{}.rce", damaged.to_bare_string()));
    std::fs::write(path, b"truncated").unwrap();
    let arguments = custody_backup(
        fixture.up.principal,
        fixture.phone.code(),
        rtk_custodian::keys::BACKUP_DECLARATION,
    );
    let (status, answer) = fixture
        .daemon
        .cli(&["secret", "backup", "--args", &arguments], None)
        .await;
    assert!(
        status.success(),
        "backup failed: {}",
        answer["reply"]["outcome"]
    );
    let result = &answer["reply"]["result"];
    assert_eq!(result["secrets"], serde_json::json!([handle]));
    assert_eq!(
        result["omitted_principals"],
        serde_json::json!([fixture.up.principal])
    );
    assert_eq!(result["omitted_secrets"], serde_json::json!([damaged]));
    fixture.stop().await;
}
/// §7.11 R-IND′. Only the original issuer's answer removes the old term.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacement_evidence_survives_restart() {
    use rtk_testkit::credential_api::{AUTHORIZATION_CODE, OAUTH_CLIENT};
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let url = format!("{}/oauth/settle", fixture.api.origin());
    let (handle, first) = fixture
        .exchange_with(AUTHORIZATION_CODE.as_bytes(), |request| {
            request["exchange"]["settlement_url"] = url.into();
        })
        .await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&first).await)
            .await,
    );
    let (_, next) = fixture
        .generate(
            serde_json::json!({"kind":"token","bytes":32}),
            Some(handle),
            |_| {},
        )
        .await;
    let next = next.expect_err("activation");
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&next).await)
            .await,
    );
    let mut request = serde_json::json!({"handle":handle,"generation":1});
    let (status, answer) = fixture
        .daemon
        .cli(&["secret", "retire", "--args", &request.to_string()], None)
        .await;
    assert!(status.success(), "{answer}");
    assert_eq!(answer["reply"]["result"]["live_values"], 2);
    let read = async |fixture: &secret::Fixture| {
        let view = completed(
            fixture
                .daemon
                .call::<ops::SecretGet>(&SecretRequest { handle })
                .await,
        );
        view.handle.decode().unwrap().labels().join(" ")
    };
    let labels = read(&fixture).await;
    assert!(
        labels.contains("claimed revoked")
            && labels.contains("(v2), independent")
            && labels.contains(" + "),
        "{labels}"
    );
    let (status, display) = fixture
        .daemon
        .cli_human(&[
            "secret",
            "get",
            "--args",
            &serde_json::json!({"handle":handle}).to_string(),
        ])
        .await;
    assert!(
        status.success()
            && display.contains("claimed revoked")
            && display.contains("unevidenced live values 2"),
        "{display}"
    );
    request["client_id"] = "another-client".into();
    let (status, _) = fixture
        .daemon
        .cli(&["secret", "retire", "--args", &request.to_string()], None)
        .await;
    assert!(!status.success());
    assert_eq!(fixture.api.revoked(), 0);
    request["client_id"] = OAUTH_CLIENT.into();
    for _ in 0..2 {
        let (status, answer) = fixture
            .daemon
            .cli(&["secret", "retire", "--args", &request.to_string()], None)
            .await;
        assert!(status.success(), "{answer}");
        assert_eq!(answer["reply"]["result"]["live_values"], 1);
        assert_eq!(fixture.api.revoked(), 1);
        fixture.restart(None).await;
    }
    let labels = read(&fixture).await;
    assert!(
        labels.contains("unevidenced live values 1")
            && labels.contains("revoked, confirmed by its issuer")
            && !labels.contains("claimed revoked"),
        "{labels}"
    );
    fixture.stop().await;
}
