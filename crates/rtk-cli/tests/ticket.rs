#![cfg(unix)]
//! Enrollment by ticket through the `rtk` binary (PRD §4.2): the issuing operator's native
//! client opens the ticket's sealed bearer token and prints the ticket to hand over; the
//! enrolling device's native client presents it and seals the token back to the issuer, bound
//! to its presentation. The issuing daemon redeems the ticket once.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use rtk_api::{Operation, dto::*, ops};
use rtk_cli::DaemonLease;
use rtk_identity::{TicketClaim, TicketGrant};
use serde_json::{Value, json};

fn rtk(state: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
        .current_dir(state)
        .env_clear()
        .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
        .arg("--json")
        .arg("--start-daemon")
        .arg("--state-dir")
        .arg(state)
        .args(args)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("rtk {args:?}: {}", String::from_utf8_lossy(&output.stderr)))
}

async fn call<O: Operation>(lease: &DaemonLease, request: &Value) -> Response<O::Result> {
    let body = lease
        .client()
        .call(
            O::spec(),
            &serde_json::to_vec(request).unwrap(),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn redeem(claim: &Value) -> Value {
    json!({
        "new_device": false,
        "display_name": "",
        "link": {"step": "redeem-ticket", "claim": claim},
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handed_over_ticket_enrolls_one_device_once() {
    let issuer = tempfile::tempdir().unwrap();
    let enrolling = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();

    let issued = rtk(issuer.path(), &["enroll", "--issue-ticket"]);
    assert_eq!(issued["reply"]["status"], "completed", "{issued}");
    let grant: Rce<TicketGrant> =
        serde_json::from_value(issued["reply"]["result"]["ticket"].clone()).unwrap();
    let grant = grant.decode().unwrap();
    let handoff = issued["reply"]["result"]["handoff"].as_str().unwrap();
    // The API answer carries the bearer token only sealed; the handoff carries it in the open
    // for the operator to hand over.
    let token = handoff.split_once('#').unwrap().1;
    assert_eq!(token.len(), 64);
    let answer = serde_json::to_string(&issued["reply"]["result"]["ticket"]).unwrap();
    assert!(!answer.contains(token));

    let presented = rtk(enrolling.path(), &["enroll", "--ticket", handoff]);
    assert_eq!(presented["reply"]["status"], "completed", "{presented}");
    let claim = presented["reply"]["result"]["claim"].clone();
    let decoded: Rce<TicketClaim> = serde_json::from_value(claim.clone()).unwrap();
    let decoded = decoded.decode().unwrap();
    assert_eq!(decoded.presentation.proof.ticket, grant.ticket.id);
    assert_eq!(
        Some(decoded.presentation.certificate.statement.principal),
        grant.ticket.principal
    );
    // A handoff that is not a ticket is refused before any daemon sees it.
    let refused = rtk(other.path(), &["enroll", "--ticket", "not-a-ticket"]);
    assert_eq!(refused["reply"]["outcome"], "malformed", "{refused}");
    let second = rtk(other.path(), &["enroll", "--ticket", handoff]);
    let second = second["reply"]["result"]["claim"].clone();

    // The issuing daemon, attached to its sequencer, redeems the claim once.
    let lease =
        DaemonLease::start_with_binary(issuer.path(), rtk_testkit::bin_path("rtkd", "rtkd"))
            .await
            .unwrap();
    let up = call::<ops::Up>(&lease, &json!({"broker": null, "display_name": null})).await;
    assert!(matches!(up.reply, Reply::Completed { .. }), "{up:?}");
    let approval = match call::<ops::Enroll>(&lease, &redeem(&claim)).await.reply {
        Reply::Completed { result } => result.approval.unwrap().decode().unwrap(),
        reply => panic!("redemption: {reply:?}"),
    };
    assert_eq!(approval.certificate, decoded.presentation.certificate);
    assert_eq!(
        Some(approval.credential.statement.principal_id),
        grant.ticket.principal
    );
    // Another device presenting the same ticket is refused.
    let reused = call::<ops::Enroll>(&lease, &redeem(&second)).await;
    assert!(
        matches!(
            reused.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::NotAdmitted,
                ..
            }
        ),
        "{reused:?}"
    );
    lease.shutdown().await;
}
