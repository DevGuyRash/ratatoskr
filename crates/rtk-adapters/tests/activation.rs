#![cfg(unix)]
#[path = "common/commands.rs"]
mod commands;
mod common;

use rtk_adapters::activation::*;
use rtk_types::{HasOutcome, Outcome, PrincipalId, WakeLevel};
use rtk_wake::NotificationFlags;
use std::fs;
use std::path::Path;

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
        secret_handles: vec![SecretHandleInfo {
            handle: rtk_types::SecretHandle::new(
                rtk_types::SecretHandleId::from_bytes([8; 16]),
                "credential-metadata-sentinel".to_owned(),
                rtk_types::SecretKind::Token,
                Vec::new(),
                None,
                rtk_types::Timestamp::from_millis(100),
                Vec::new(),
            ),
            use_class: rtk_types::UseClass::Veiled,
        }],
        inherited_constraints: vec!["constraint\ncontinued".to_owned()],
        flags: NotificationFlags {
            mentioned: true,
            replied_to: true,
        },
    }
}

fn request(program: impl AsRef<Path>, args: Vec<String>) -> ActivationRequest {
    ActivationRequest {
        agent: PrincipalId::from_bytes([5; 16]),
        command: ActivationCommand::new(program.as_ref().display().to_string(), args).unwrap(),
        briefing: briefing(),
    }
}

#[test]
fn process_receives_the_complete_multiline_briefing_on_stdin() {
    let Some(sh) = commands::require_program(
        "sh",
        "process_receives_the_complete_multiline_briefing_on_stdin",
    ) else {
        return;
    };

    if commands::require_program("cat", "activation stdin").is_none()
        || commands::require_program("env", "activation environment").is_none()
    {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("briefing");
    // The shell is the test harness, not the launcher's command construction.
    let req = request(
        &sh,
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
    let received = fs::read_to_string(output).unwrap();
    assert_eq!(received, expected);
    assert!(received.contains(&rtk_types::SecretHandleId::from_bytes([8; 16]).to_string()));
    assert!(received.contains("use class: veiled"));
    assert!(!received.contains("credential-metadata-sentinel"));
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
    let Some(true_cmd) = commands::require_program(
        "true",
        "wake_evidence_target_cap_and_launch_failure_are_enforced",
    ) else {
        return;
    };
    let Some(false_cmd) = commands::require_program(
        "false",
        "wake_evidence_target_cap_and_launch_failure_are_enforced",
    ) else {
        return;
    };
    let Some(cat_cmd) = commands::require_program(
        "cat",
        "wake_evidence_target_cap_and_launch_failure_are_enforced",
    ) else {
        return;
    };

    let mut adapter = ActivationAdapter::new(1);
    let wake = common::text("wake", WakeLevel::Normal);
    let no_wake = common::text("flag only", WakeLevel::None);
    assert_eq!(
        adapter
            .activate(request(&true_cmd, vec![]), &no_wake)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut wrong_target = request(&true_cmd, vec![]);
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
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("hold");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    let run = adapter
        .activate(request(&cat_cmd, vec![fifo.display().to_string()]), &wake)
        .unwrap()
        .unwrap();
    assert!(
        adapter
            .activate(request(&false_cmd, vec![]), &wake)
            .unwrap()
            .is_none()
    );
    let mut other_agent = request(&true_cmd, vec![]);
    other_agent.agent = PrincipalId::from_bytes([6; 16]);
    assert_eq!(
        adapter.activate(other_agent, &wake).unwrap_err().outcome(),
        Outcome::Overloaded
    );
    fs::write(&fifo, b"release").unwrap();
    assert!(adapter.finish(run).unwrap().success());
    let run = adapter
        .activate(request(&true_cmd, vec![]), &wake)
        .unwrap()
        .unwrap();
    assert!(adapter.finish(run).unwrap().success());
    assert_eq!(
        ActivationAdapter::new(0)
            .activate(request(&true_cmd, vec![]), &wake)
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
}

#[test]
fn completion_token_cannot_release_another_adapters_slot() {
    let Some(false_cmd) = commands::require_program(
        "false",
        "completion_token_cannot_release_another_adapters_slot",
    ) else {
        return;
    };
    let Some(cat_cmd) = commands::require_program(
        "cat",
        "completion_token_cannot_release_another_adapters_slot",
    ) else {
        return;
    };

    let wake = common::text("wake", WakeLevel::Normal);
    let mut first = ActivationAdapter::new(1);
    let mut second = ActivationAdapter::new(1);
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("hold");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    let a = first
        .activate(request(&cat_cmd, vec![fifo.display().to_string()]), &wake)
        .unwrap()
        .unwrap();
    let b = second
        .activate(request(&cat_cmd, vec![fifo.display().to_string()]), &wake)
        .unwrap()
        .unwrap();
    assert!(second.finish(a).is_err());
    assert!(
        second
            .activate(request(&false_cmd, vec![]), &wake)
            .unwrap()
            .is_none()
    );
    drop(first);
    fs::write(&fifo, b"release").unwrap();
    assert!(second.finish(b).unwrap().success());
}

#[test]
fn malformed_briefing_never_launches() {
    let Some(true_cmd) = commands::require_program("true", "malformed_briefing_never_launches")
    else {
        return;
    };

    let mut req = request(&true_cmd, vec![]);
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
            request(&true_cmd, vec![]),
            &common::text("wake", WakeLevel::Normal),
        )
        .unwrap()
        .unwrap();
    assert!(adapter.finish(run).unwrap().success());
}

#[cfg(target_os = "linux")]
#[test]
fn exited_child_releases_capacity_even_when_its_token_is_lost() {
    let Some(sh) = commands::require_program(
        "sh",
        "exited_child_releases_capacity_even_when_its_token_is_lost",
    ) else {
        return;
    };
    let Some(cat_cmd) = commands::require_program(
        "cat",
        "exited_child_releases_capacity_even_when_its_token_is_lost",
    ) else {
        return;
    };
    let Some(true_cmd) = commands::require_program(
        "true",
        "exited_child_releases_capacity_even_when_its_token_is_lost",
    ) else {
        return;
    };

    for keep_token in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let mut adapter = ActivationAdapter::new(1);
        let wake = common::text("wake", WakeLevel::Normal);
        let run = adapter
            .activate(
                request(
                    &sh,
                    vec![
                        "-c".to_owned(),
                        "echo $$ > \"$1\"".to_owned(),
                        "agent".to_owned(),
                        pid_file.display().to_string(),
                    ],
                ),
                &wake,
            )
            .unwrap()
            .unwrap();
        let old = if keep_token {
            Some(run)
        } else {
            drop(run);
            None
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let pid = loop {
            if let Ok(pid) = fs::read_to_string(&pid_file) {
                let pid: u32 = pid.trim().parse().unwrap();
                if fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|status| {
                    status
                        .lines()
                        .any(|line| line.starts_with("State:") && line.contains("Z (zombie)"))
                }) {
                    break pid;
                }
            }
            assert!(std::time::Instant::now() < deadline, "child did not exit");
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        let fifo = dir.path().join("hold-new-run");
        nix::unistd::mkfifo(
            &fifo,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        let next = adapter
            .activate(request(&cat_cmd, vec![fifo.display().to_string()]), &wake)
            .unwrap();
        assert!(next.is_some(), "an exited run still owns the agent slot");
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "exited child was not reaped"
        );
        if let Some(old) = old {
            assert!(adapter.finish(old).unwrap().success());
        }
        assert!(
            adapter
                .activate(request(&true_cmd, vec![]), &wake)
                .unwrap()
                .is_none(),
            "finishing the reaped run freed the new run's slot"
        );
        fs::write(&fifo, b"release").unwrap();
        assert!(adapter.finish(next.unwrap()).unwrap().success());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn agent_output_is_not_sent_to_daemon_streams() {
    if commands::require_program("readlink", "activation output streams").is_none() {
        return;
    }

    let Some(sh) = commands::require_program("sh", "agent_output_is_not_sent_to_daemon_streams")
    else {
        return;
    };

    let mut adapter = ActivationAdapter::new(1);
    let run = adapter.activate(request(&sh, vec!["-c".to_owned(), "test \"$(readlink /proc/$$/fd/1)\" = /dev/null && test \"$(readlink /proc/$$/fd/2)\" = /dev/null".to_owned()]), &common::text("wake", WakeLevel::Normal)).unwrap().unwrap();
    assert!(adapter.finish(run).unwrap().success());
}

#[test]
fn try_finish_polls_without_blocking_and_releases_completed_slot() {
    let Some(cat_cmd) = commands::require_program(
        "cat",
        "try_finish_polls_without_blocking_and_releases_completed_slot",
    ) else {
        return;
    };
    let Some(true_cmd) = commands::require_program(
        "true",
        "try_finish_polls_without_blocking_and_releases_completed_slot",
    ) else {
        return;
    };

    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("poll");
    nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    let wake = common::text("wake", WakeLevel::Normal);
    let mut adapter = ActivationAdapter::new(1);
    let run = adapter
        .activate(request(&cat_cmd, vec![fifo.display().to_string()]), &wake)
        .unwrap()
        .unwrap();
    let started = std::time::Instant::now();
    assert_eq!(adapter.try_finish(&run).unwrap(), None);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    fs::write(&fifo, b"release").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let status = loop {
        if let Some(status) = adapter.try_finish(&run).unwrap() {
            break status;
        }
        assert!(std::time::Instant::now() < deadline, "child did not finish");
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    assert!(status.success());
    assert!(adapter.finish(run).unwrap().success());
    let next = adapter
        .activate(request(&true_cmd, vec![]), &wake)
        .unwrap()
        .unwrap();
    assert!(adapter.finish(next).unwrap().success());
}

/// PRD §15.3 W4. Independently exercise the process boundary at the full
/// population. The network timing and grant checks run in rtk-e2e.
#[test]
#[ignore = "W4 launches real processes and times admission in release mode"]
fn w4_activation_pressure() {
    let mut adapter = ActivationAdapter::new(8);
    let sleep = commands::require_program("sleep", "W4 activation").expect("sleep required");
    let jobs = (1..=500u64)
        .map(|i| {
            let agent = PrincipalId::from_bytes(u128::from(i).to_be_bytes());
            let wake = common::dispatch_for(
                rtk_proto::Payload::Text(rtk_proto::TextPayload {
                    text: format!("wake {i}"),
                    supersedes: None,
                }),
                WakeLevel::Normal,
                i,
                [agent].into(),
            );
            let mut action = request(&sleep, vec!["3".into()]);
            action.agent = agent;
            (action, wake)
        })
        .collect::<Vec<_>>();
    let start = std::time::Instant::now();
    let mut active = vec![];
    let mut overloaded = 0;
    for (job, wake) in jobs {
        match adapter.activate(job, &wake) {
            Ok(Some(token)) => active.push(token),
            Ok(None) => panic!("distinct recipients must not coalesce"),
            Err(error) => {
                assert_eq!(error.outcome(), Outcome::Overloaded);
                overloaded += 1;
            }
        }
    }
    let elapsed = start.elapsed();
    eprintln!(
        "W4 activation elapsed={elapsed:?} active={} overloaded={overloaded}",
        active.len()
    );
    assert_eq!((active.len(), overloaded), (8, 492));
    assert!(elapsed < std::time::Duration::from_secs(1));
    for token in active {
        assert!(adapter.finish(token).unwrap().success());
    }
}
