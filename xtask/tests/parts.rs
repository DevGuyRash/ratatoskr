//! The parts of `cargo xtask ci`: together they run every test program once for each set of features,
//! and the verdict notices what is missing.

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use xtask::ci::{
    self, Batch, Features, Outcome, Part, PartRecord, Program, Record, Share, batches, judge,
    part_batches,
};

fn program(package: &str, kind: &str, name: &str, features: Features) -> Program {
    Program {
        package: package.into(),
        kind: kind.into(),
        name: name.into(),
        features,
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn an_empty_system_install_cannot_pass_the_installed_part() {
    let results = tempfile::tempdir().unwrap();
    let runner = std::env::current_exe().unwrap();
    let error = ci::run_tests(Part::Installed, results.path(), &runner).unwrap_err();
    assert!(error.contains("requires Linux"), "{error}");
    assert!(results.path().read_dir().unwrap().next().is_none());
}

/// Every program of this very workspace is in one share, whatever the number of machines.
#[test]
fn the_shares_run_every_test_program_of_the_workspace_exactly_once() {
    let all = ci::programs().unwrap();
    let targets = all
        .iter()
        .filter(|p| p.kind == "test" && p.features == Features::Workspace)
        .count();
    assert!(targets > 500, "{targets} test targets");
    for of in [1, 2, 9] {
        for features in [Features::Workspace, Features::All] {
            let mut ran: Vec<Program> = (1..=of)
                .flat_map(|number| batches(&all, features, Share { number, of }, &BTreeMap::new()))
                .flat_map(|batch| batch.programs)
                .collect();
            ran.sort();
            let expected: Vec<Program> = all
                .iter()
                .filter(|p| p.features == features)
                .cloned()
                .collect();
            assert_eq!(ran, expected, "{features:?} in {of} shares");
        }
    }
    // On one machine and on many, the parts leave no program out and run none twice.
    for parts in [ci::whole(), ci::shared()] {
        let mut ran: Vec<Program> = parts
            .iter()
            .flat_map(|part| part_batches(*part, &all, &BTreeMap::new()))
            .flat_map(|batch| batch.programs)
            .collect();
        ran.sort();
        assert_eq!(ran, all, "{parts:?}");
    }
    let installed: Vec<String> = part_batches(Part::Installed, &all, &BTreeMap::new())
        .iter()
        .flat_map(|batch| batch.programs.iter().map(Program::id))
        .collect();
    assert_eq!(installed, ["rtk-e2e.test.system_install"]);
    let machines: Vec<Part> = ci::shared();
    for (kind, whole) in [
        ("tests", Part::Tests(Share::ALL)),
        ("lint", Part::Lint(Share::ALL)),
    ] {
        assert!(ci::whole().contains(&whole));
        let shares: Vec<String> = machines
            .iter()
            .map(ToString::to_string)
            .filter(|name| name.starts_with(kind))
            .collect();
        let numbered: Vec<String> = (1..=shares.len())
            .map(|number| format!("{kind}-{number}-of-{}", shares.len()))
            .collect();
        assert_eq!(shares, numbered, "no share is missing");
    }
}

#[test]
fn programs_of_one_name_run_together_and_documentation_alone() {
    let all = [
        program("a", "lib", "a", Features::Workspace),
        program("a", "doc", "a", Features::Workspace),
        program("a", "test", "links", Features::Workspace),
        program("b", "test", "links", Features::Workspace),
        program("b", "test", "links", Features::All),
    ];
    let commands = |features| -> Vec<String> {
        batches(&all, features, Share::ALL, &BTreeMap::new())
            .iter()
            .map(|batch: &Batch| batch.command().join(" "))
            .collect()
    };
    assert_eq!(
        commands(Features::Workspace),
        [
            "test --locked --no-fail-fast --workspace --lib --test links",
            "test --locked --no-fail-fast --workspace --doc",
        ]
    );
    assert_eq!(
        commands(Features::All),
        ["test --locked --no-fail-fast -p b --all-features --test links"]
    );
}

/// A test whose features nothing turns on would never run.
#[test]
fn a_test_program_that_no_part_can_build_is_an_error() {
    let metadata = |package: &str| {
        json!({ "packages": [{ "name": package, "targets": [
            { "name": "gated", "kind": ["test"], "test": true, "doctest": false,
              "required-features": ["extra"] }
        ]}]})
    };
    let on = ci::select(&metadata("p"), "p v0.1.0 (/x)|default,extra\n").unwrap();
    assert_eq!(on, [program("p", "test", "gated", Features::Workspace)]);
    let refused = ci::select(&metadata("p"), "p v0.1.0 (/x)|default\n").unwrap_err();
    assert!(refused.contains("p test gated"), "{refused}");
    let listed = ci::select(&metadata("rtk-custodian"), "rtk-custodian v0.1.0 (/x)|\n").unwrap();
    assert_eq!(
        listed,
        [program("rtk-custodian", "test", "gated", Features::All)]
    );
    // Cargo would refuse `--test gated` for the whole workspace.
    let mut twice = metadata("rtk-custodian");
    let mut namesake = metadata("p")["packages"][0].clone();
    namesake["targets"][0]["required-features"] = json!([]);
    twice["packages"].as_array_mut().unwrap().push(namesake);
    let features = "rtk-custodian v0.1.0 (/x)|\np v0.1.0 (/x)|\n";
    let refused = ci::select(&twice, features).unwrap_err();
    assert!(
        refused.starts_with("p.test.gated: another package"),
        "{refused}"
    );
}

fn write(path: &Path, value: &impl serde::Serialize) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

#[test]
fn the_verdict_passes_only_when_every_part_and_every_program_did() {
    let parts = [Part::Gates, Part::Tests(Share { number: 1, of: 2 })];
    let programs = [
        program("a", "test", "one", Features::Workspace),
        program("a", "test", "one", Features::All),
    ];
    let judged = |change: &dyn Fn(&Path)| {
        let from = tempfile::tempdir().unwrap();
        for (index, part) in parts.iter().enumerate() {
            // Each part comes from a machine of its own.
            let results = from.path().join(format!("results-{part}"));
            let record = PartRecord {
                part: part.to_string(),
                commit: "c1".into(),
                seconds: 60,
                failure: None,
            };
            write(&results.join(format!("parts/{part}.json")), &record);
            let record = Record {
                program: programs[index].clone(),
                outcome: Outcome::Passed,
                seconds: 1,
            };
            write(
                &results.join(format!("programs/{}.json", programs[index].id())),
                &record,
            );
        }
        change(from.path());
        let results = tempfile::tempdir().unwrap();
        ci::collect(from.path(), results.path()).unwrap();
        let verdict = judge(&parts, &programs, "c1", results.path());
        let table = std::fs::read_to_string(results.path().join("results.md")).unwrap();
        (verdict, table)
    };

    let (verdict, table) = judged(&|_| {});
    assert_eq!(verdict, Ok(()));
    assert!(
        table.contains("2 passed, 0 failed and 0 did not run"),
        "{table}"
    );

    let (verdict, table) = judged(&|from| {
        std::fs::remove_dir_all(from.join("results-tests-1-of-2")).unwrap();
    });
    let problems = verdict.unwrap_err();
    assert!(
        problems.contains("tests-1-of-2: did not finish"),
        "{problems}"
    );
    assert!(
        problems.contains("a.test.one.all-features: did not run"),
        "{problems}"
    );
    assert!(table.contains("## Did not run: 1"), "{table}");

    for (outcome, said) in [
        (Outcome::Failed, "failed"),
        (Outcome::TimedOut, "stopped at the time limit"),
        (Outcome::DidNotCompile, "did not compile"),
        (Outcome::Unfinished, "started, did not finish"),
    ] {
        let (verdict, table) = judged(&|from| {
            let programs_dir = from.join("results-gates/programs");
            let record = Record {
                program: programs[0].clone(),
                outcome,
                seconds: 1,
            };
            write(&programs_dir.join("a.test.one.json"), &record);
            std::fs::write(
                programs_dir.join("a.test.one.log"),
                "test good ... ok\ntest bad::case ... FAILED\n",
            )
            .unwrap();
        });
        assert!(
            verdict
                .unwrap_err()
                .contains(&format!("a.test.one: {said}")),
            "{outcome:?}"
        );
        assert!(table.contains("[output](programs/a.test.one.log)"));
        assert_eq!(
            table.contains("`bad::case`"),
            outcome != Outcome::Unfinished,
            "{table}"
        );
    }

    let (verdict, table) = judged(&|from| {
        write(
            &from.join("results-gates/programs/a.test.one.json"),
            &Record {
                program: programs[0].clone(),
                outcome: Outcome::Skipped,
                seconds: 0,
            },
        );
    });
    assert_eq!(verdict, Ok(()));
    assert!(
        table.contains("1 passed, 0 failed and 0 did not run")
            && table.contains("## Skipped: 1")
            && table.contains("| a.test.one | skipped"),
        "{table}"
    );

    // A part that ran at another commit says nothing about this one.
    let (verdict, _) = judged(&|from| {
        let record = PartRecord {
            part: "gates".into(),
            commit: "c0".into(),
            seconds: 1,
            failure: None,
        };
        write(&from.join("results-gates/parts/gates.json"), &record);
    });
    assert!(verdict.unwrap_err().contains("gates: ran at c0"));
}

/// Real Cargo, the real runner, and a real test program that passes.
#[test]
fn a_batch_leaves_the_result_and_output_of_each_program_it_ran() {
    let results = tempfile::tempdir().unwrap();
    let batch = Batch {
        arguments: ["test", "--locked", "--no-fail-fast", "-p", "rtk-types"]
            .map(str::to_owned)
            .to_vec(),
        programs: vec![program("rtk-types", "test", "bounds", Features::Workspace)],
    };
    ci::run_batch(
        batch,
        results.path(),
        Path::new(env!("CARGO_BIN_EXE_xtask")),
    )
    .unwrap();
    let names: BTreeSet<String> = std::fs::read_dir(results.path().join("programs"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        names.iter().map(String::as_str).collect::<Vec<_>>(),
        [
            "rtk-types.test.bounds.json",
            "rtk-types.test.bounds.log",
            "rtk-types.test.bounds.sha256"
        ]
    );
    let record: Record = serde_json::from_slice(
        &std::fs::read(results.path().join("programs/rtk-types.test.bounds.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(record.outcome, Outcome::Passed);
    let log =
        std::fs::read_to_string(results.path().join("programs/rtk-types.test.bounds.log")).unwrap();
    assert!(log.contains("test result: ok."), "{log}");
}

#[test]
fn a_successful_libtest_with_no_exercised_cases_is_skipped() {
    let directory = tempfile::tempdir().unwrap();
    let names = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    let target = program("p", "test", "empty", Features::Workspace);
    write(&names.path().join(exe.file_name().unwrap()), &target);
    let status = ci::run_program(
        names.path(),
        directory.path(),
        exe.to_str().unwrap(),
        &["--exact".into(), "absent".into()],
    )
    .unwrap();
    assert_eq!(status, 0);
    let record: Record =
        serde_json::from_slice(&std::fs::read(directory.path().join("p.test.empty.json")).unwrap())
            .unwrap();
    assert_eq!(record.outcome, Outcome::Skipped);
}

#[cfg(unix)]
#[test]
fn the_runner_ends_as_the_program_ended_and_says_how() {
    let run = |script: &str, minutes: Option<&str>| {
        let directory = tempfile::tempdir().unwrap();
        let names = tempfile::tempdir().unwrap();
        let shell = program("p", "test", "shell", Features::Workspace);
        write(&names.path().join("sh"), &shell);
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_xtask"));
        command
            .args(["run-program", names.path().to_str().unwrap()])
            .arg(directory.path())
            .args(["/bin/sh", "-c", script]);
        match minutes {
            Some(minutes) => command.env("RTK_CI_PROGRAM_MINUTES", minutes),
            None => command.env_remove("RTK_CI_PROGRAM_MINUTES"),
        };
        let output = command.output().unwrap();
        let record = std::fs::read(directory.path().join("p.test.shell.json")).unwrap();
        let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
        (
            output.status.code(),
            record["outcome"].as_str().unwrap().to_owned(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    let (code, outcome, output) = run("echo said; echo complained >&2", None);
    assert_eq!((code, outcome.as_str()), (Some(0), "passed"));
    assert_eq!(output, "said\ncomplained\n");
    for (passed, expected) in [(0, "skipped"), (1, "passed")] {
        let (code, outcome, _) = run(
            &format!(
                "echo 'test result: ok. {passed} passed; 0 failed; 3 ignored; 0 measured; 0 filtered out'"
            ),
            None,
        );
        assert_eq!((code, outcome.as_str()), (Some(0), expected));
    }
    let (code, outcome, output) = run("echo said; exit 7", None);
    assert_eq!((code, outcome.as_str()), (Some(7), "failed"));
    assert!(output.starts_with("said\n") && output.contains("exit status: 7"));
    let (code, outcome, _) = run("kill -9 $$", None);
    assert_eq!((code, outcome.as_str()), (Some(101), "failed"));
    let (code, outcome, _) = run("exec sleep 60", Some("0"));
    assert_eq!((code, outcome.as_str()), (Some(101), "timed-out"));
    // A process that stays behind with the output open does not hold the run.
    let started = std::time::Instant::now();
    let (code, _, _) = run("sleep 30 & echo done", None);
    assert_eq!(code, Some(0));
    assert!(started.elapsed().as_secs() < 20);
}
