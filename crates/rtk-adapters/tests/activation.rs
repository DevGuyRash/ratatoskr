//! Tier D through its real process boundary (§11.7, §17.1): a keeper process runs the command
//! once, ends it at its limit or with the daemon, and leaves a record a later daemon can settle.
#![cfg(unix)]
#[path = "common/commands.rs"]
mod commands;
mod common;

use rtk_adapters::activation::*;
use rtk_adapters::briefing::Rendered;
use rtk_types::{EnforcementClass, HasOutcome, Outcome, PrincipalId, WakeLevel};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

/// A stall this long is a failure; nothing here is a performance bound.
const WAIT: Duration = Duration::from_secs(60);
const AGENT: PrincipalId = PrincipalId::from_bytes([5; 16]);

/// The keeper process: this test binary, re-executed with only this "test" selected.
#[test]
fn keeper_entry() {
    if std::env::var_os("RTK_TEST_KEEPER").is_some() {
        keep(std::io::stdin(), |_, _| Err("test layer".into())).unwrap();
    }
}

fn keeper() -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["keeper_entry", "--exact"])
        .env("RTK_TEST_KEEPER", "1");
    command
}

struct Fixture {
    state: tempfile::TempDir,
    sh: PathBuf,
}

impl Fixture {
    fn new(test: &str) -> Option<Self> {
        for tool in ["cat", "env", "sleep", "touch"] {
            commands::require_program(tool, test)?;
        }
        Some(Self {
            sh: commands::require_program("sh", test)?,
            state: tempfile::tempdir().unwrap(),
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.state.path().join(name)
    }

    /// The shell is the stand-in agent, with a script the test wrote. The launcher uses none.
    fn settings(&self, script: &str) -> RunSettings {
        RunSettings {
            command: vec![self.sh.display().to_string(), "-c".into(), script.into()]
                .try_into()
                .unwrap(),
            workspace: Some(self.state.path().to_owned()),
            confined: false,
            limit_ms: WAIT.as_millis() as u64,
            environment: Environment(vec![("PATH".into(), std::env::var("PATH").unwrap())]),
            excluded_cores: Vec::new(),
        }
    }

    fn launch(&self, name: &str, settings: RunSettings, briefing: &str) -> Run {
        let wake = common::text("wake", WakeLevel::Normal).wake();
        Activation::authorize(
            AGENT,
            [&wake],
            settings,
            &Rendered {
                text: briefing.into(),
                shown: Vec::new(),
                named: Vec::new(),
            },
            self.path(name),
        )
        .unwrap()
        .launch(keeper())
        .unwrap()
    }
}

fn until<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(Instant::now() < deadline, "waited for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn ended(run: &mut Run) -> RunEnd {
    until("the run to end", || match run.poll().unwrap() {
        Recovered::Ended(end) => Some(end),
        Recovered::Ending => None,
        Recovered::NotStarted => panic!("the command never started"),
    })
}

#[cfg(target_os = "linux")]
fn read(path: &std::path::Path) -> String {
    until("a file of the agent", || {
        fs::read_to_string(path)
            .ok()
            .filter(|text| text.ends_with('\n'))
    })
}

/// Whether `pid` runs: a zombie does not.
#[cfg(target_os = "linux")]
fn runs(pid: &str) -> bool {
    fs::read_to_string(format!("/proc/{}/stat", pid.trim())).is_ok_and(|stat| {
        stat.rsplit_once(')')
            .is_some_and(|(_, rest)| !rest.trim_start().starts_with('Z'))
    })
}

#[test]
fn the_command_gets_the_briefing_and_only_the_environment_it_was_given() {
    let Some(f) = Fixture::new("activation briefing") else {
        return;
    };
    let briefing = format!(
        "line one\n$(touch pwned) `touch pwned`\n{}\n",
        "x".repeat(200_000)
    );
    let mut settings = f.settings("cat > briefing; env > environment; pwd > directory");
    settings
        .environment
        .0
        .push(("RTK_API_TOKEN".into(), "for this run".into()));
    assert!(!format!("{settings:?}").contains("for this run"));
    let mut run = f.launch("run", settings, &briefing);
    assert_eq!(ended(&mut run), RunEnd::Completed);
    assert_eq!(run.class(), Some(RunClass::UNCONFINED));
    assert_eq!(
        run.class().unwrap().enforcement,
        EnforcementClass::X0,
        "an agent started directly is not mediated"
    );
    assert_eq!(fs::read_to_string(f.path("briefing")).unwrap(), briefing);
    assert!(!f.path("pwned").exists());
    let environment = fs::read_to_string(f.path("environment")).unwrap();
    for line in environment.lines() {
        let name = line.split_once('=').unwrap().0;
        assert!(
            ["PATH", "RTK_API_TOKEN", "PWD", "SHLVL", "_", "OLDPWD"].contains(&name),
            "unexpected variable {name}"
        );
    }
}

#[test]
fn every_failure_says_what_happened() {
    let Some(f) = Fixture::new("activation failures") else {
        return;
    };
    let mut run = f.launch("status", f.settings("cat > /dev/null; exit 3"), "briefing");
    assert_eq!(ended(&mut run), RunEnd::Exited(3));

    let mut run = f.launch("signal", f.settings("kill -9 $$"), "briefing");
    assert_eq!(ended(&mut run), RunEnd::Killed);

    // Nobody reads it, whether or not a pipe can hold it, or only its beginning is read.
    for (name, script, briefing) in [
        ("unread-short", "exit 0", "briefing".to_owned()),
        ("unread-long", "exec <&-; exit 0", "x".repeat(1 << 20 >> 1)),
        ("unread-rest", "head -c 4 > /dev/null", "x".repeat(100_000)),
    ] {
        let mut run = f.launch(name, f.settings(script), &briefing);
        assert_eq!(ended(&mut run), RunEnd::BriefingUnread, "{name}");
    }

    let mut missing = f.settings("");
    missing.command = vec!["/nonexistent/agent".into()].try_into().unwrap();
    let mut run = f.launch("missing", missing, "briefing");
    let end = ended(&mut run);
    assert!(matches!(end, RunEnd::StartFailed(_)), "{end:?}");
    assert_eq!(end.failure(), Some(Outcome::Failed));

    // A confinement that cannot be built is reported, and the command does not run without it.
    let mut confined = f.settings("touch ran-unconfined");
    confined.confined = true;
    let mut run = f.launch("confined", confined, "briefing");
    let end = ended(&mut run);
    assert_eq!(end, RunEnd::ConfinementAbsent("test layer".into()));
    assert_eq!(end.failure(), Some(Outcome::CapabilityAbsent));
    assert!(!f.path("ran-unconfined").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn an_agent_that_never_finishes_is_ended_with_its_children() {
    let Some(f) = Fixture::new("activation limit") else {
        return;
    };
    let mut settings =
        f.settings("trap '' TERM; sleep 600 & echo $! > child; echo $$ > agent; wait; wait");
    settings.limit_ms = 1_500;
    let mut run = f.launch("run", settings, "briefing");
    let (agent, child) = (read(&f.path("agent")), read(&f.path("child")));
    assert!(runs(&agent) && runs(&child));
    let end = ended(&mut run);
    assert_eq!(end, RunEnd::TimeLimit);
    assert_eq!(end.failure(), Some(Outcome::TimedOut));
    until("the agent's processes to end", || {
        (!runs(&agent) && !runs(&child)).then_some(())
    });
}

#[cfg(target_os = "linux")]
#[test]
fn a_daemon_that_goes_away_takes_the_agent_with_it_and_the_next_one_learns_so() {
    let Some(f) = Fixture::new("activation daemon loss") else {
        return;
    };
    let mut run = f.launch(
        "run",
        f.settings("echo $$ > agent; exec sleep 600"),
        "briefing",
    );
    let agent = read(&f.path("agent"));
    assert_eq!(recover(&f.path("run")).unwrap(), Recovered::Ending);
    // The daemon's end of the pipe closes, as it does when the daemon is killed.
    run.stop();
    let end = until("the keeper to finish", || {
        match recover(&f.path("run")).unwrap() {
            Recovered::Ending => None,
            settled => Some(settled),
        }
    });
    assert_eq!(end, Recovered::Ended(RunEnd::Interrupted));
    assert!(!runs(&agent), "no agent is left when the run is settled");
    // Settling is repeatable: a daemon that crashes while it settles learns the same.
    assert_eq!(recover(&f.path("run")).unwrap(), end);
}

#[cfg(target_os = "linux")]
#[test]
fn a_killed_keeper_leaves_no_agent_for_the_next_run_to_meet() {
    let Some(f) = Fixture::new("activation keeper loss") else {
        return;
    };
    let mut run = f.launch(
        "run",
        f.settings("echo $PPID > keeper; echo $$ > agent; exec sleep 600"),
        "briefing",
    );
    let (keeper, agent) = (read(&f.path("keeper")), read(&f.path("agent")));
    until("the agent's record", || run.class());
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(keeper.trim().parse().unwrap()),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    assert_eq!(ended(&mut run), RunEnd::Interrupted);
    until("the orphaned agent to end", || {
        (!runs(&agent)).then_some(())
    });
}

#[test]
fn a_run_settled_as_never_started_can_no_longer_start() {
    let Some(f) = Fixture::new("activation fence") else {
        return;
    };
    // The daemon died after making the directory and before the keeper got to run.
    fs::create_dir(f.path("run")).unwrap();
    assert_eq!(recover(&f.path("run")).unwrap(), Recovered::NotStarted);
    // The late keeper finds the run decided.
    let plan = serde_json::json!({
        "directory": f.path("run"),
        "settings": f.settings("touch ran"),
        "briefing": "briefing",
    });
    let plan = serde_json::to_vec(&plan).unwrap();
    let mut child = keeper()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    std::io::Write::write_all(&mut stdin, &(plan.len() as u64).to_be_bytes()).unwrap();
    std::io::Write::write_all(&mut stdin, &plan).unwrap();
    assert!(child.wait().unwrap().success());
    drop(stdin);
    assert!(!f.path("ran").exists());
    // A run whose directory was never made did not start either.
    assert_eq!(recover(&f.path("absent")).unwrap(), Recovered::NotStarted);
}

#[test]
fn only_wakes_that_reached_this_agent_authorize_a_run() {
    let Some(f) = Fixture::new("activation evidence") else {
        return;
    };
    let rendered = Rendered {
        text: String::new(),
        shown: Vec::new(),
        named: Vec::new(),
    };
    let authorize = |agent, wakes: &[&rtk_proto::WakeCleared]| {
        Activation::authorize(
            agent,
            wakes.iter().copied(),
            f.settings("true"),
            &rendered,
            f.path("run"),
        )
        .map(|_| ())
        .map_err(|error| error.outcome())
    };
    let wake = common::text("wake", WakeLevel::Normal).wake();
    let quiet = common::text("flag only", WakeLevel::None).wake();
    assert_eq!(authorize(AGENT, &[&wake]), Ok(()));
    for wakes in [&[][..], &[&quiet], &[&wake, &quiet]] {
        assert_eq!(authorize(AGENT, wakes), Err(Outcome::PolicyDenied));
    }
    assert_eq!(
        authorize(PrincipalId::from_bytes([7; 16]), &[&wake]),
        Err(Outcome::PolicyDenied),
        "a wake for someone else"
    );
}

#[test]
fn a_command_is_an_argument_list() {
    for argv in [vec![], vec![""], vec!["agent", "a\0b"]] {
        let argv: Vec<String> = argv.into_iter().map(str::to_owned).collect();
        assert_eq!(
            ActivationCommand::try_from(argv).unwrap_err().outcome(),
            Outcome::Malformed
        );
    }
}

/// PRD §15.3 W4. Independently exercise the process boundary at the full population. The
/// network timing and grant checks run in rtk-e2e; the daemon's cap runs in rtkd.
#[test]
#[ignore = "W4 launches real processes and times admission in release mode"]
fn w4_activation_pressure() {
    let f = Fixture::new("W4 activation").expect("shell tools required");
    let mut slots = rtk_wake::ActivationLimiter::new(8);
    let start = Instant::now();
    let mut active = Vec::new();
    let mut overloaded = 0;
    for index in 0..500 {
        match slots.try_start() {
            Ok(()) => active.push(f.launch(
                &format!("run-{index}"),
                f.settings("cat > /dev/null; sleep 3"),
                "briefing",
            )),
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
    assert!(elapsed < Duration::from_secs(1));
    for mut run in active {
        assert_eq!(ended(&mut run), RunEnd::Completed);
    }
}
