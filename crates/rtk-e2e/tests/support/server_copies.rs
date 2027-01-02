//! One server and its copies through the shipped programs (PRD §5.1, §17.5, §19): however a copy came
//! to be, it lets members read and nothing else, and nobody acts for the organization from it.
use super::*;
use std::sync::{Arc, Mutex};

/// A program that has to refuse gets this long. One that runs is ended with status 124.
const REFUSES_WITHIN: &str = "60";

fn output(mut command: Command) -> (Option<i32>, String) {
    let output = command.stdin(Stdio::null()).output().unwrap();
    let said =
        [output.stdout, output.stderr].map(|text| String::from_utf8_lossy(&text).into_owned());
    (output.status.code(), said.concat())
}

/// `rtkd server STEP --dir DIR MORE`.
pub(super) fn step(
    machine: &Machine,
    step: &str,
    directory: &Path,
    more: &[&str],
) -> (bool, String) {
    let mut command = machine.command(rtkd());
    command.args(["server", step, "--dir"]).arg(directory);
    command.args(more);
    let (status, said) = output(command);
    (status == Some(0), said)
}
pub(super) fn succeeds(machine: &Machine, name: &str, directory: &Path, more: &[&str]) -> String {
    let (done, said) = step(machine, name, directory, more);
    assert!(done, "{name}: {said}");
    said
}

/// Start `program` where it has to refuse, and return what it said.
pub(super) fn refuses(machine: &Machine, program: PathBuf, arguments: &[&str]) -> String {
    let mut command = machine.command("/usr/bin/timeout".into());
    command.arg(REFUSES_WITHIN).arg(program).args(arguments);
    let (status, said) = output(command);
    assert!(
        !matches!(status, None | Some(0 | 124)),
        "{arguments:?} ran and ended with {status:?}: {said}"
    );
    said
}

/// Copy as somebody would who knows nothing of Ratatoskr.
fn cp(from: &Path, to: &Path) {
    let status = Command::new("/usr/bin/cp")
        .arg("-a")
        .args([from, to])
        .status()
        .unwrap();
    assert!(status.success());
}

pub(super) fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// A running `rtkd`, and what it has said so far.
struct Watched {
    service: Service,
    said: Arc<Mutex<String>>,
}
impl Watched {
    fn start(machine: &Machine, arguments: &[&str]) -> Self {
        let mut child = machine
            .command(rtkd())
            .args(arguments)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let said = Arc::new(Mutex::new(String::new()));
        let heard = said.clone();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                let mut heard = heard.lock().unwrap();
                heard.push_str(&line);
                heard.push('\n');
            }
        });
        Self {
            service: Service(child),
            said,
        }
    }
    /// Everything it said, once that includes `expected`.
    fn says(&self, expected: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let said = self.said.lock().unwrap().clone();
            if said.contains(expected) {
                return said;
            }
            assert!(Instant::now() < deadline, "never said {expected:?}: {said}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    /// The broker of a copy, which tells its members what it knows and accepts nothing.
    fn is_closed(&self) -> String {
        let said = self.says("invite them again");
        assert!(
            said.contains("lets members read and accepts nothing else"),
            "{said}"
        );
        said
    }
}

/// Start a server directory that has to be a closed copy.
fn start(server: &Server) -> Watched {
    let arguments = ["server", "run", "--dir", text(&server.directory)];
    Watched::start(&server.machine, &arguments)
}
/// That it is closed, and that nobody operates it.
fn is_closed(server: &Server, running: &Watched) -> String {
    let said = running.is_closed();
    assert!(said.contains("without the operator's daemon"), "{said}");
    assert!(!operated(server), "{said}");
    said
}
fn operated(server: &Server) -> bool {
    server.machine.rtk(&["daemon", "status"])["reply"]["result"]["running"].is_array()
}

fn invites(server: &Server) {
    assert!(!server.invitation(&[]).is_empty());
}

#[test]
fn a_directory_put_back_with_other_tools_brings_nobody_back() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (ada, ada_daemon, ada_id) = server.enroll_agent();
    let (bob, bob_daemon, bob_id) = server.enroll_agent();
    let space = open_direct(&ada, &bob_id);
    say(&ada, &space, "before the copy");
    hears(&bob, "before the copy");
    // Neither of them learns what follows from anybody but the server.
    ada_daemon.stop();
    bob_daemon.stop();
    running.stop();
    let aside = server.machine.disk.path().join("aside");
    cp(&server.directory, &aside);

    let running = server.run();
    let expelled = server.machine.expel(&ada_id);
    assert!(expelled["note"].as_str().unwrap().contains(&ada_id));
    running.stop();

    std::fs::remove_dir_all(&server.directory).unwrap();
    cp(&aside, &server.directory);
    let running = start(&server);
    let (ada_daemon, bob_daemon) = (ada.daemon(), bob.daemon());
    ada.rtk(&["send", "--space", &space, "--text", "still here"]);
    std::thread::sleep(Duration::from_secs(30));
    let query = json!({"query": "still here", "page": {"limit": 10}}).to_string();
    let found = bob.done(&["message", "search", "--args", &query]);
    assert_eq!(found["items"], json!([]), "{found}");
    let said = is_closed(&server, &running);
    assert!(said.contains("the old disk is still the server"), "{said}");
    let (usable, said) = step(&server.machine, "check", &server.directory, &[]);
    assert!(!usable && said.contains("a copy of a server"), "{said}");
    for service in [ada_daemon, bob_daemon, running.service] {
        service.stop();
    }
}

/// PRD §19 step 3: the server stays closed until its operator reconciles. Nothing can show what its
/// own journals lost with the disk, so the operator is shown that and accepts it.
#[test]
fn an_operator_accepts_what_a_copy_may_miss_and_the_server_goes_on() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let (ada, ada_daemon, ada_id) = server.enroll_agent();
    let (bob, bob_daemon, bob_id) = server.enroll_agent();
    let space = open_direct(&ada, &bob_id);
    say(&ada, &space, "before the copy");
    hears(&bob, "before the copy");
    ada_daemon.stop();
    bob_daemon.stop();
    running.stop();
    let aside = server.machine.disk.path().join("aside");
    cp(&server.directory, &aside);
    let running = server.run();
    server.machine.expel(&ada_id);
    running.stop();
    std::fs::remove_dir_all(&server.directory).unwrap();
    cp(&aside, &server.directory);

    let gone = "--original-is-gone";
    let (done, said) = step(&server.machine, "resume", &server.directory, &[gone]);
    assert!(!done && said.contains("Repeat each removal"), "{said}");
    let (_, code) = said.rsplit_once("--accept-loss ").unwrap();
    let code: String = code.chars().take_while(char::is_ascii_hexdigit).collect();
    let wrong = "0".repeat(code.len());
    let (done, said) = step(
        &server.machine,
        "resume",
        &server.directory,
        &[gone, "--accept-loss", &wrong],
    );
    assert!(!done && said.contains("without a code"), "{said}");
    succeeds(
        &server.machine,
        "resume",
        &server.directory,
        &[gone, "--accept-loss", &code],
    );

    let running = server.run();
    let (ada_daemon, bob_daemon) = (ada.daemon(), bob.daemon());
    say(&bob, &space, "after the copy");
    hears(&ada, "after the copy");
    // What was lost is repeated, which a closed copy refuses.
    let expelled = server.machine.expel(&ada_id);
    assert!(expelled["note"].as_str().unwrap().contains(&ada_id));
    invites(&server);
    for service in [ada_daemon, bob_daemon] {
        service.stop();
    }
    running.stop();
}

#[test]
fn a_copy_never_becomes_the_whole_server_by_a_final_backup() {
    let server = Server::set_up(rtk_testkit::free_port());
    server.run().stop();
    let path = |name: &str| server.machine.disk.path().join(name);
    let machine = &server.machine;
    succeeds(
        machine,
        "backup",
        &server.directory,
        &["--to", text(&path("copy"))],
    );

    let restored = path("restored");
    succeeds(
        machine,
        "restore",
        &restored,
        &["--from", text(&path("copy"))],
    );
    let washed = path("washed");
    let (done, said) = step(
        machine,
        "backup",
        &restored,
        &["--final", "--to", text(&washed)],
    );
    assert!(!done && said.contains("copy of a server"), "{said}");
    assert!(!washed.exists() && !path("washed.partial").exists());
    let restored = Server {
        machine: Machine {
            state: restored.join("operator"),
            ..Machine::new()
        },
        directory: restored,
        fingerprint: server.fingerprint.clone(),
    };
    let running = start(&restored);
    is_closed(&restored, &running);
    running.service.stop();

    // A backup is a copy where it lies, too.
    let operator = path("copy/operator");
    let said = daemon_refuses(
        machine,
        &["run", "--token-stdin", "--state-dir", text(&operator)],
    );
    assert!(said.contains("copy of a server's operator"), "{said}");
}

/// `rtkd run` reads 32 bytes before it does anything.
fn daemon_refuses(machine: &Machine, arguments: &[&str]) -> String {
    let mut command = machine.command("/usr/bin/timeout".into());
    command
        .arg(REFUSES_WITHIN)
        .arg(rtkd())
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(&[7; 32]).unwrap();
    let output = child.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !matches!(output.status.code(), None | Some(0 | 124)),
        "{arguments:?} ran and ended with {}: {said}",
        output.status
    );
    said
}

#[test]
fn a_disk_in_another_machine_is_a_copy_until_it_comes_back() {
    let mut server = Server::set_up_on(Machine::with_id("a"), rtk_testkit::free_port());
    let running = server.run();
    invites(&server);
    running.stop();
    let home = std::mem::replace(&mut server.machine, Machine::with_id("b"));
    server.machine.state = home.state.clone();

    let configuration = server.directory.join("broker/broker.toml");
    let arguments = ["broker", "--config", text(&configuration)];
    let broker = Watched::start(&server.machine, &arguments);
    let said = broker.is_closed();
    assert!(said.contains("made on another machine"), "{said}");
    broker.service.stop();
    let running = start(&server);
    is_closed(&server, &running);
    running.service.stop();

    // Nothing was written that the disk brings home with it.
    server.machine = home;
    let running = server.run();
    invites(&server);
    running.stop();
    // A plain copy of it stays one there, though the original is gone.
    let aside = server.machine.disk.path().join("aside");
    cp(&server.directory, &aside);
    let said = refuses(
        &server.machine,
        rtkd(),
        &["server", "run", "--dir", text(&aside)],
    );
    assert!(
        said.contains("names the broker of another directory"),
        "{said}"
    );
}

#[test]
fn nothing_starts_where_a_server_was_moved_away() {
    let server = Server::set_up(rtk_testkit::free_port());
    server.run().stop();
    let last = server.machine.disk.path().join("last");
    let machine = &server.machine;
    succeeds(
        machine,
        "backup",
        &server.directory,
        &["--final", "--to", text(&last)],
    );
    let said = refuses(
        machine,
        rtkd(),
        &["server", "run", "--dir", text(&server.directory)],
    );
    assert!(said.contains("moved"), "{said}");
    let configuration = server.directory.join("broker/broker.toml");
    let said = refuses(
        machine,
        rtkd(),
        &["broker", "--config", text(&configuration)],
    );
    assert!(said.contains("moved into"), "{said}");
    let state = ["run", "--token-stdin", "--state-dir", text(&machine.state)];
    let said = daemon_refuses(machine, &state);
    assert!(said.contains("moved by a final backup"), "{said}");
    let asked = machine.rtk(&["--start-daemon", "enroll", "--issue-ticket"]);
    assert_ne!(asked["reply"]["status"], "completed", "{asked}");
    assert!(!operated(&server));
}

#[test]
fn a_second_operator_costs_the_first_one_nothing() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    let invitation = server.invitation(&[]);
    let twins = tempfile::tempdir().unwrap();
    let alone = twins.path().join("alone");
    std::fs::create_dir(&alone).unwrap();
    cp(&server.directory.join("operator"), &alone.join("operator"));
    let whole = twins.path().join("whole");
    cp(&server.directory, &whole);
    let cancelled = server
        .machine
        .done(&["enroll", "--cancel-ticket", &invitation]);
    assert!(cancelled["note"].is_string(), "{cancelled}");

    // To the twins that invitation is still open.
    for twin in [alone, whole] {
        let state = twin.join("operator");
        let arguments = ["run", "--token-stdin", "--state-dir", text(&state)];
        let said = daemon_refuses(&server.machine, &arguments);
        assert!(said.contains("copy of a server's operator"), "{said}");
    }
    let stranger = server.join();
    let refused = stranger.rtk(&["--start-daemon", "enroll", "--ticket", &invitation]);
    assert_eq!(refused["reply"]["outcome"], "not-admitted", "{refused}");
    let (_ada, ada_daemon, _) = server.enroll_agent();
    ada_daemon.stop();
    running.stop();
}

/// The same with a failure at `point`, as if the machine had stopped there.
fn interrupted(machine: &Machine, name: &str, directory: &Path, more: &[&str], point: &str) {
    let mut command = rtk_testkit::crash_command(rtkd());
    command
        .env_clear()
        .env("RTK_FAILPOINTS", format!("{point}=crash"))
        .current_dir(machine.disk.path())
        .args(["server", name, "--dir"])
        .arg(directory)
        .args(more);
    let (_, said) = output(command);
    assert!(
        said.contains(&format!("rtk failpoint {point}: crash")),
        "{said}"
    );
}

#[test]
fn an_interrupted_move_is_finished_by_the_same_command() {
    let server = Server::set_up(rtk_testkit::free_port());
    let running = server.run();
    invites(&server);
    running.stop();
    let (machine, old) = (&server.machine, &server.directory);
    let path = |name: &str| machine.disk.path().join(name);
    let (last, new) = (path("last"), path("new"));

    // Cut off, a backup is none, whatever somebody calls it since.
    let (plain, renamed) = (path("plain"), path("renamed"));
    let to = ["--to", text(&plain)];
    interrupted(machine, "backup", old, &to, "server.backup.copied");
    std::fs::rename(path("plain.partial"), &renamed).unwrap();
    let from = ["--from", text(&renamed)];
    let (done, said) = step(machine, "restore", &path("early"), &from);
    assert!(!done && said.contains("is not finished"), "{said}");

    let away = ["--final", "--to", text(&last)];
    interrupted(machine, "backup", old, &away, "server.backup.ready");
    interrupted(machine, "backup", old, &away, "server.backup.moved");
    assert!(!last.exists());
    refuses(machine, rtkd(), &["server", "run", "--dir", text(old)]);
    // Restored now, it would be used up, and the command that made it would go on from it.
    let unfinished = path("last.partial");
    let early = path("early");
    let from = ["--from", text(&unfinished)];
    let (done, said) = step(machine, "restore", &early, &from);
    assert!(!done && said.contains("is not finished"), "{said}");
    // Now the unfinished directory is the server. Nothing else clears it away.
    let other = Server::set_up(rtk_testkit::free_port());
    let (done, said) = step(
        &other.machine,
        "backup",
        &other.directory,
        &["--to", text(&last)],
    );
    assert!(!done && said.contains("finish what began it"), "{said}");
    interrupted(machine, "backup", old, &away, "server.backup.published");
    let from = ["--from", text(&last)];
    let (done, said) = step(machine, "restore", &early, &from);
    assert!(!done && said.contains("is not finished"), "{said}");
    succeeds(machine, "backup", old, &away);
    let (again, said) = step(machine, "backup", old, &away);
    assert!(!again && said.contains("moved"), "{said}");
    assert!(!early.exists());

    let back = ["--from", text(&last)];
    interrupted(machine, "restore", &new, &back, "server.restore.ready");
    interrupted(machine, "restore", &new, &back, "server.restore.used");
    assert!(!new.exists());
    let said = succeeds(machine, "restore", &new, &back);
    assert!(said.contains("as it was when it was stopped"), "{said}");
    let moved = Server {
        machine: Machine {
            state: new.join("operator"),
            ..Machine::new()
        },
        directory: new,
        fingerprint: server.fingerprint.clone(),
    };
    let running = moved.run();
    let (_ada, ada_daemon, _) = moved.enroll_agent();
    ada_daemon.stop();
    running.stop();

    // A used backup is not made whole again, whatever is repeated.
    let (again, _) = step(machine, "backup", old, &away);
    assert!(!again);
    let said = succeeds(machine, "restore", &path("second"), &back);
    assert!(said.contains("may miss"), "{said}");
}

#[test]
fn a_server_runs_once_and_is_not_moved_while_any_part_of_it_runs() {
    let port = rtk_testkit::free_port();
    let server = Server::set_up(port);
    let (machine, directory) = (&server.machine, &server.directory);
    let last = machine.disk.path().join("last");
    let away = ["--final", "--to", text(&last)];
    let configuration = directory.join("broker/broker.toml");
    let broker = ["broker", "--config", text(&configuration)];

    let running = Service(
        machine
            .command(rtkd())
            .args(broker)
            .stdin(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "the broker never listened");
        std::thread::sleep(Duration::from_millis(100));
    }
    let (moved, said) = step(machine, "backup", directory, &away);
    assert!(!moved && said.contains("is running"), "{said}");
    let said = refuses(machine, rtkd(), &broker);
    assert!(said.contains("already runs"), "{said}");
    refuses(
        machine,
        rtkd(),
        &["server", "run", "--dir", text(directory)],
    );
    running.stop();

    let running = machine.daemon();
    let (moved, said) = step(machine, "backup", directory, &away);
    assert!(!moved && said.contains("is running"), "{said}");
    let state = ["run", "--token-stdin", "--state-dir", text(&machine.state)];
    let said = daemon_refuses(machine, &state);
    assert!(said.contains("already running"), "{said}");
    running.stop();
    assert!(!last.exists());
    succeeds(machine, "backup", directory, &away);
}

/// §4.4, §5.1. A copy of an installation is not a second device. Even starting
/// the embedded broker by hand must not create two independent sequencers.
#[test]
fn a_personal_copy_on_another_machine_explains_why_it_cannot_run() {
    let original = Machine::with_id("a");
    let daemon = original.daemon();
    assert_eq!(original.done(&["up"])["embedded_broker"], true);
    daemon.stop();

    let copy = Machine::with_id("b");
    cp(&original.state, &copy.state);
    let daemon = original.daemon();
    let said = refuses(
        &copy,
        rtk(),
        &["--state-dir", text(&copy.state), "daemon", "run"],
    );
    assert!(
        said.contains("another machine") && said.contains("separate device"),
        "{said}"
    );

    // Redirect the copied config to the copied folder, as the daemon would.
    let config = copy.state.join("broker/broker.toml");
    let contents = std::fs::read_to_string(&config).unwrap();
    let updated = contents.replace(text(&original.state), text(&copy.state));
    assert_ne!(contents, updated);
    std::fs::write(&config, updated).unwrap();
    let said = refuses(&copy, rtkd(), &["broker", "--config", text(&config)]);
    assert!(
        said.contains("another machine") && said.contains("separate device"),
        "{said}"
    );
    original.done(&[
        "space",
        "create",
        "--name",
        "still here",
        "--without-separation",
    ]);
    daemon.stop();
}

/// Nothing moves a person's own installation as a whole, so its broker makes no claim (§5.1).
#[test]
fn a_person_may_move_their_own_installation() {
    let mut machine = Machine::new();
    let daemon = machine.daemon();
    let up = machine.done(&["up"]);
    assert_eq!(up["embedded_broker"], true, "{up}");
    machine.done(&[
        "space",
        "create",
        "--name",
        "before",
        "--without-separation",
    ]);
    daemon.stop();
    let moved = machine.disk.path().join("moved");
    cp(&machine.state, &moved);
    std::fs::remove_dir_all(&machine.state).unwrap();
    machine.state = moved;
    let daemon = machine.daemon();
    machine.done(&["up"]);
    machine.done(&["space", "create", "--name", "after", "--without-separation"]);
    daemon.stop();
}

/// The names somebody chooses are no reason to delete what lies beside them.
#[test]
fn a_backup_and_a_restore_delete_nothing_they_did_not_make() {
    let machine = Machine::new();
    let path = |name: &str| machine.disk.path().join(name);
    let port = rtk_testkit::free_port();
    let address = format!("127.0.0.1:{port}");
    let server = path("team.partial");
    let decided = [
        ["--domain", "example.org"],
        ["--address", &address],
        ["--listen", &address],
        ["--member-address", "127.0.0.1"],
        ["--operator", "Example Org"],
        ["--jurisdiction", "NL"],
        ["--infrastructure", "our own rack"],
    ];
    succeeds(&machine, "init", &server, &decided.concat());
    succeeds(
        &machine,
        "backup",
        &server,
        &["--to", text(&path("team.bak"))],
    );
    assert!(server.join("connection.toml").exists());

    // The one name it does use may belong to somebody else.
    let theirs = path("copy.partial");
    std::fs::create_dir(&theirs).unwrap();
    std::fs::write(theirs.join("letter"), "mine").unwrap();
    let (done, said) = step(&machine, "backup", &server, &["--to", text(&path("copy"))]);
    assert!(!done && said.contains("did not make it"), "{said}");
    // Names that look like ours are no proof either.
    for name in ["unfinished.lock", ".tmp-of-theirs"] {
        std::fs::write(theirs.join(name), "").unwrap();
    }
    let (done, said) = step(&machine, "backup", &server, &["--to", text(&path("copy"))]);
    assert!(!done && said.contains("did not make it"), "{said}");
    assert_eq!(std::fs::read(theirs.join("letter")).unwrap(), b"mine");

    let last = path("last.partial");
    let away = ["--final", "--to", text(&last)];
    succeeds(&machine, "backup", &server, &away);
    let back = ["--from", text(&last)];
    let (done, said) = step(&machine, "restore", &path("last"), &back);
    assert!(!done && said.contains("did not make it"), "{said}");
    let said = succeeds(&machine, "restore", &path("last.new"), &back);
    assert!(said.contains("as it was when it was stopped"), "{said}");
    assert!(last.join("connection.toml").exists());
}

#[test]
fn of_two_restores_at_once_one_makes_the_server() {
    let server = Server::set_up(rtk_testkit::free_port());
    server.run().stop();
    let machine = &server.machine;
    let path = |name: &str| machine.disk.path().join(name);
    let last = path("last");
    let away = ["--final", "--to", text(&last)];
    succeeds(machine, "backup", &server.directory, &away);
    let places = [path("one"), path("two")];
    // Each has read the backup as unused before the other one takes it.
    let restores = places.each_ref().map(|place| {
        machine
            .command(rtkd())
            .env("RTK_FAILPOINTS", "server.restore.ready=sleep(20000)")
            .args(["server", "restore", "--from", text(&last), "--dir"])
            .arg(place)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    });
    let mut whole = 0;
    for (restore, place) in restores.into_iter().zip(&places) {
        let output = restore.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        let (_, checked) = step(machine, "check", place, &[]);
        if said.contains("as it was when it was stopped") {
            whole += 1;
            assert!(checked.contains("This is the server itself"), "{checked}");
        } else {
            assert!(said.contains("may miss"), "{said}");
            assert!(checked.contains("a copy of a server"), "{checked}");
        }
    }
    assert_eq!(whole, 1);
}

fn unmarked_primary(directory: &Path) -> PathBuf {
    let primary = directory.join("broker/primary.db");
    rusqlite::Connection::open(&primary)
        .unwrap()
        .execute_batch("DROP TABLE rtk_primary_layout")
        .unwrap();
    primary
}

#[test]
fn an_old_primary_stops_the_broker_and_the_whole_server() {
    let server = Server::set_up(rtk_testkit::free_port());
    server.run().stop();
    let primary = unmarked_primary(&server.directory);
    let before = std::fs::read(&primary).unwrap();
    let config = server.directory.join("broker/broker.toml");
    for arguments in [
        &["broker", "--config", text(&config)][..],
        &["broker", "--config", text(&config), "--restored"][..],
        &["server", "run", "--dir", text(&server.directory)][..],
    ] {
        let said = refuses(&server.machine, rtkd(), arguments);
        assert!(
            said.contains("development build") && said.contains("Set it up anew"),
            "{said}"
        );
        assert_eq!(std::fs::read(&primary).unwrap(), before);
    }
}

#[test]
fn an_old_primary_does_not_consume_a_final_backup() {
    let server = Server::set_up(rtk_testkit::free_port());
    server.run().stop();
    let machine = &server.machine;
    let last = machine.disk.path().join("last");
    succeeds(
        machine,
        "backup",
        &server.directory,
        &["--final", "--to", text(&last)],
    );
    // A downgrade must not consume even a final backup, before or after
    // the primary itself has been checked.
    let journal = last.join("broker/authority.db");
    let db = rusqlite::Connection::open(&journal).unwrap();
    db.execute_batch("UPDATE rtk_journal_layout SET version=99")
        .unwrap();
    drop(db);
    let destination = machine.disk.path().join("new");
    let (done, said) = step(machine, "restore", &destination, &["--from", text(&last)]);
    assert!(!done && said.contains("newer version"), "{said}");
    assert!(last.join("final").is_file());
    assert!(!destination.exists());
    rusqlite::Connection::open(journal)
        .unwrap()
        .execute_batch("UPDATE rtk_journal_layout SET version=2")
        .unwrap();
    let primary = unmarked_primary(&last);
    let before = std::fs::read(&primary).unwrap();
    let (done, said) = step(machine, "restore", &destination, &["--from", text(&last)]);
    assert!(!done && said.contains("development build"), "{said}");
    assert!(last.join("final").is_file());
    assert!(!destination.exists());
    assert_eq!(std::fs::read(primary).unwrap(), before);
}
