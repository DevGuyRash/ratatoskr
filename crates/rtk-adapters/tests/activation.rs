#![cfg(unix)]
mod common;

use rtk_adapters::activation::*;
use rtk_types::{HasOutcome, Outcome, PrincipalId, WakeLevel};
use rtk_wake::NotificationFlags;
use std::fs;

fn briefing() -> Briefing {
    let message = common::text("first\nsecond", WakeLevel::Normal);
    Briefing {
        unread_messages: vec![BriefingMessage {
            message: message.message().annotation().statement.message_ref(),
            summary: "first\nsecond".to_owned(),
        }],
        active_notices: vec!["notice one\nnotice two\tindent".to_owned()],
        open_requests: vec!["open\nrequest".to_owned()],
        followed_registers: vec![RegisterValue {
            name: "plan".to_owned(),
            value: "step one\nstep two".to_owned(),
        }],
        secret_handles: Vec::new(),
        inherited_constraints: vec!["constraint\ncontinued".to_owned()],
        flags: NotificationFlags {
            mentioned: true,
            replied_to: true,
        },
    }
}

fn request(program: &str, args: Vec<String>) -> ActivationRequest {
    ActivationRequest {
        agent: PrincipalId::from_bytes([5; 16]),
        command: ActivationCommand::new(program, args).unwrap(),
        briefing: briefing(),
    }
}

#[test]
fn process_receives_the_complete_multiline_briefing_on_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("briefing");
    // The shell is the test harness, not the launcher's command construction.
    let req = request(
        "/bin/sh",
        vec![
            "-c".to_owned(),
            "cat > \"$1\"; env > \"$2\"".to_owned(),
            "fake-agent".to_owned(),
            output.display().to_string(),
            dir.path().join("env").display().to_string(),
        ],
    );
    let expected = req.briefing.render().unwrap();
    let mut adapter = ActivationAdapter::new(1);
    let run = adapter
        .activate(req, &common::text("wake", WakeLevel::Normal))
        .unwrap()
        .unwrap();
    assert!(adapter.finish(run).unwrap().success());
    assert_eq!(fs::read_to_string(output).unwrap(), expected);
    let env = fs::read_to_string(dir.path().join("env")).unwrap();
    for line in env.lines() {
        let name = line.split_once('=').unwrap().0;
        assert!(
            [
                "PATH", "HOME", "USER", "LANG", "LC_ALL", "PWD", "SHLVL", "_"
            ]
            .contains(&name),
            "unexpected inherited variable {name}"
        );
    }
}

#[test]
fn wake_evidence_target_cap_and_launch_failure_are_enforced() {
    let mut adapter = ActivationAdapter::new(1);
    let wake = common::text("wake", WakeLevel::Normal);
    let no_wake = common::text("flag only", WakeLevel::None);
    assert_eq!(
        adapter
            .activate(request("/bin/true", vec![]), &no_wake)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut wrong_target = request("/bin/true", vec![]);
    wrong_target.agent = PrincipalId::from_bytes([7; 16]);
    assert_eq!(
        adapter.activate(wrong_target, &wake).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert!(
        adapter
            .activate(request("/nonexistent/rtk-agent", vec![]), &wake)
            .is_err()
    );
    let run = adapter
        .activate(request("/bin/true", vec![]), &wake)
        .unwrap()
        .unwrap();
    assert!(
        adapter
            .activate(request("/bin/false", vec![]), &wake)
            .unwrap()
            .is_none()
    );
    let mut other_agent = request("/bin/true", vec![]);
    other_agent.agent = PrincipalId::from_bytes([6; 16]);
    assert_eq!(
        adapter.activate(other_agent, &wake).unwrap_err().outcome(),
        Outcome::Overloaded
    );
    assert!(adapter.finish(run).unwrap().success());
    let run = adapter
        .activate(request("/bin/true", vec![]), &wake)
        .unwrap()
        .unwrap();
    assert!(adapter.finish(run).unwrap().success());
    assert_eq!(
        ActivationAdapter::new(0)
            .activate(request("/bin/true", vec![]), &wake)
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
}

#[test]
fn completion_token_cannot_release_another_adapters_slot() {
    let wake = common::text("wake", WakeLevel::Normal);
    let mut first = ActivationAdapter::new(1);
    let mut second = ActivationAdapter::new(1);
    let a = first
        .activate(request("/bin/true", vec![]), &wake)
        .unwrap()
        .unwrap();
    let b = second
        .activate(request("/bin/true", vec![]), &wake)
        .unwrap()
        .unwrap();
    assert!(second.finish(a).is_err());
    assert!(
        second
            .activate(request("/bin/false", vec![]), &wake)
            .unwrap()
            .is_none()
    );
    assert!(second.finish(b).unwrap().success());
}

#[test]
fn malformed_briefing_never_launches() {
    let mut req = request("/bin/true", vec![]);
    req.briefing.followed_registers[0].name = "bad\x1b".to_owned();
    let mut adapter = ActivationAdapter::new(1);
    assert_eq!(
        adapter
            .activate(req, &common::text("wake", WakeLevel::Normal))
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    let run = adapter
        .activate(
            request("/bin/true", vec![]),
            &common::text("wake", WakeLevel::Normal),
        )
        .unwrap()
        .unwrap();
    assert!(adapter.finish(run).unwrap().success());
}
