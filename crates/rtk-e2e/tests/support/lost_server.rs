//! The machine of a server is lost, and its operator goes on from the object store that holds its
//! journals, a backup and the heads that independent witnesses signed, with the shipped commands
//! alone (PRD §4.6, §19).
use super::server_copies::{refuses, step, succeeds, text};
use super::*;
use rtk_testkit::s3::{Authentication, FakeStore};
use std::os::unix::fs::PermissionsExt;

/// Somebody else's object store, which only the holder of its credential can use.
struct ObjectStore {
    disk: tempfile::TempDir,
    fake: FakeStore,
    secret: String,
    _runtime: tokio::runtime::Runtime,
}
impl ObjectStore {
    fn serve() -> Self {
        let mut secret = [0; 32];
        let mut random = std::fs::File::open("/dev/urandom").unwrap();
        std::io::Read::read_exact(&mut random, &mut secret).unwrap();
        let secret = data_encoding::HEXLOWER.encode(&secret);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let ca = rtk_testkit::TestCa::new();
        let (endpoint, fake, _) = runtime.block_on(rtk_testkit::s3::serve_s3(
            &ca,
            Authentication::SigV4(secret.clone()),
        ));
        let disk = tempfile::tempdir().unwrap();
        std::fs::write(disk.path().join("ca.pem"), ca.cert_pem()).unwrap();
        let access = rtk_testkit::credential_api::S3_ACCESS_KEY;
        let store = Self {
            disk,
            fake,
            secret,
            _runtime: runtime,
        };
        let credential = format!("{access}\n{}\n", store.secret);
        std::fs::write(store.credential(), credential).unwrap();
        std::fs::write(
            store.tables(),
            format!(
                r#"
[journal.object_store]
endpoint = "{endpoint}/bucket/journals"
region = "eu-central-1"
credentials = "credential"
ca = "ca.pem"
addresses = ["127.0.0.1"]
retention_days = 37
synchronous_ack_domains = ["zone-a", "zone-b"]
[journal.object_store.primary]
storage = ["our-own-disk"]
credentials = ["our-own-account"]
backup_repositories = ["another-disk"]
[journal.object_store.journal]
storage = ["journal-bucket"]
credentials = ["journal-role"]
"#
            ),
        )
        .unwrap();
        store
    }
    fn credential(&self) -> PathBuf {
        self.disk.path().join("credential")
    }
    fn tables(&self) -> PathBuf {
        self.disk.path().join("journals.toml")
    }
    fn readable_by(&self, mode: u32) {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(self.credential(), mode).unwrap();
    }
}

#[path = "home.rs"]
mod homes;

fn home(machine: &Machine) -> (rtk_types::OrgId, rtk_types::PrincipalId, [u8; 16]) {
    homes::home(&machine.state)
}

/// Send `what` until the server answered that it took it, and return the text it took.
fn acknowledged(from: &Machine, space: &str, what: &str) -> String {
    (0..5)
        .map(|time| format!("{what} {time}"))
        .find(|text| {
            let sent = from.rtk(&["send", "--space", space, "--text", text]);
            sent["reply"]["status"] == "completed"
        })
        .expect("a running server takes a message")
}

fn found(machine: &Machine, text: &str) -> Vec<Value> {
    let query = json!({"query": text, "page": {"limit": 10}}).to_string();
    let found = machine.done(&["message", "search", "--args", &query]);
    let items = found["items"].as_array().unwrap().iter();
    items
        .filter(|item| item.to_string().contains(text))
        .cloned()
        .collect()
}

/// `machine` has `text`, and has it once.
fn hears_once(machine: &Machine, text: &str) {
    hears(machine, text);
    let found = found(machine, text);
    assert_eq!(found.len(), 1, "{text:?}: {found:?}");
}

/// `machine`, which was away when `text` was deleted, checks the deletion and no longer has it.
fn loses(machine: &Machine, text: &str) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !found(machine, text).is_empty() {
        assert!(Instant::now() < deadline, "{text:?} is still there");
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// `machine` compared the log of keys with another member of `space`.
fn compared(machine: &Machine, space: &str) {
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        let spaces = machine.done(&["space", "list"]);
        let mut spaces = spaces["items"].as_array().unwrap().iter();
        let this = spaces.find(|item| item["space"] == space).unwrap();
        if this["verification"]["state"] == "verified" {
            return;
        }
        assert!(Instant::now() < deadline, "{this}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// `from` asks the person of `to`, who reads who it is and says yes.
fn open_between(from: &Machine, to: &Machine, to_id: &str) -> String {
    from.rtk(&["dm", to_id]);
    let proposal = to.wait_within(INTRODUCED, &["airlock", "list"], |airlock| {
        let held = airlock["held"].as_array()?.first()?;
        held["proposal"].as_str().map(str::to_owned)
    });
    let shown = to.rtk(&["confirm", &proposal]);
    let decision = shown["reply"]["reason"].as_str().unwrap();
    let (_, code) = decision.rsplit_once("Code: ").unwrap();
    let said = to.rtk(&["confirm", &proposal, "--code", code]);
    assert_eq!(said["reply"]["outcome"], "durably-queued", "{said}");
    from.wait_within(INTRODUCED, &["dm", to_id], |opened| {
        opened["space"].as_str().map(str::to_owned)
    })
}

/// The person of `machine` reads what `step` is about and takes it.
fn takes_loss(machine: &Machine, step: Value) {
    let asked = machine.rtk(&["space", "recover", "--args", &step.to_string()]);
    assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
    let proposal = asked["reply"]["proposal_id"].as_str().unwrap();
    let shown = machine.rtk(&["confirm", proposal]);
    let decision = shown["reply"]["reason"].as_str().unwrap();
    assert!(decision.contains("The broker was restored"), "{decision}");
    let (_, code) = decision.rsplit_once("Code: ").unwrap();
    let taken = machine.rtk(&["confirm", proposal, "--code", code]);
    let done =
        taken["reply"]["status"] == "completed" || taken["reply"]["outcome"] == "durably-queued";
    assert!(done, "{taken}");
}

/// What `machine` was told of the server's loss, as far as nobody took it yet: of `space`, or of
/// the device.
fn open_loss(machine: &Machine, space: &str) -> Option<Value> {
    let status = machine.done(&["space", "recovery", space]);
    let losses = status["broker_regressions"].as_array().unwrap();
    let open = losses.iter().find(|loss| loss["acknowledged_at"].is_null());
    open.cloned()
}

#[test]
fn a_server_comes_back_after_its_machine_is_lost() {
    let store = ObjectStore::serve();
    let port = rtk_testkit::free_port();
    let tables = store.tables();
    let journals = ["--journals", text(&tables), "--backup-retention-days", "21"];
    let machine = Machine::with_id("a");
    // The credential opens everything that brings the server back, so nobody else may read it.
    store.readable_by(0o644);
    let refused = Server::init(&machine, port, "example.org", &journals);
    let said = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(!refused.status.success(), "{said}");
    assert!(said.contains("private credentials file"), "{said}");
    assert!(!said.contains(&store.secret));
    store.readable_by(0o600);
    let missing = Server::init(&machine, port, "example.org", &journals[..2]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--backup-retention-days"));
    let mut old = Server::set_up_with(machine, port, "example.org", &journals);
    let config = std::fs::read_to_string(old.directory.join("broker/broker.toml")).unwrap();
    assert!(config.contains("backup_retention_days = 21"));
    let witnesses = watched(&mut old);
    let running = old.run();

    let original = home(&old.machine);
    let (ada, ada_daemon, ada_id) = old.enroll_agent();
    let (bob, bob_daemon, bob_id) = old.enroll_agent();
    let (dave, dave_daemon, dave_id) = old.enroll_agent();
    let (erin, erin_daemon, erin_id, _) = old.enroll_person();
    // Keep a person online in an existing conversation across the snapshot.
    // Its sender stays away after the loss, so no new send can reuse a position.
    let (sender, sender_daemon, sender_id) = old.enroll_agent();
    let shortened = open_direct(&erin, &sender_id);
    // The sender did not open it, and may not have it yet.
    sender.wait_for(&["space", "list"], |spaces| {
        let mut items = spaces["items"].as_array()?.iter();
        items.any(|item| item["space"] == shortened).then_some(())
    });
    say(&sender, &shortened, "kept prefix");
    hears_once(&erin, "kept prefix");
    let kept = found(&erin, "kept prefix")[0]["message"]["seq"]
        .as_u64()
        .unwrap();
    let space = open_direct(&ada, &bob_id);
    say(&ada, &space, "before the backup");
    hears(&bob, "before the backup");
    let attached = json!({
        "space": space, "text": "with a file attached",
        "idempotency_key": rtk_types::RequestId::from_bytes([42; 16]),
        "attachments": [{"name": "sample", "media_type": "text/plain",
                         "source": {"kind": "inline", "data": "YWJj"}}]
    });
    ada.done(&["send", "--args", &attached.to_string()]);
    hears(&bob, "with a file attached");
    let with_dave = open_direct(&dave, &ada_id);
    say(&dave, &with_dave, "Dave was here");
    hears(&ada, "Dave was here");
    // Devices write into a space themselves when they compare the log of keys, and a space that
    // anything was written in after the backup ends with the server. The next time is half an hour
    // after this one.
    for (machine, space) in [
        (&ada, &space),
        (&bob, &space),
        (&ada, &with_dave),
        (&dave, &with_dave),
    ] {
        compared(machine, space);
    }
    // The server took this for Bob, who is away and gets it from the next one.
    bob_daemon.stop();
    let waiting = acknowledged(&ada, &space, "while Bob was away");
    // Ada must learn of the expulsion only from the replacement. Stop her
    // before the snapshot so her background controls cannot advance the
    // conversation with Dave past the head the new server will restore.
    ada_daemon.stop();
    let (left_open, cancelled) = (old.invitation(&[]), old.invitation(&[]));

    let away = tempfile::tempdir().unwrap();
    let (backup, heads) = (away.path().join("backup"), away.path().join("heads"));
    let to = ["--to", text(&backup)];
    for file in ["partner-return.txt", "partner-gaps.txt"] {
        std::fs::write(old.directory.join("broker").join(file), "previous return").unwrap();
    }
    succeeds(&old.machine, "backup", &old.directory, &to);
    for file in ["partner-return.txt", "partner-gaps.txt"] {
        assert!(!backup.join("broker").join(file).exists());
    }
    let earlier = store.fake.objects.lock().unwrap().clone();

    // Everything from here on is missing in the backup. Dave's removal is newer than the copy of
    // what the witnesses signed, too.
    let extra = acknowledged(&sender, &shortened, "missing suffix");
    hears_once(&erin, &extra);
    let seen = found(&erin, &extra)[0]["message"]["seq"].as_u64().unwrap();
    sender_daemon.stop();
    // Startup reads the signed burn head while the old server still has the suffix.
    erin_daemon.stop();
    let warnings = erin.disk.path().join("daemon-warnings");
    let erin_daemon = erin.daemon_with_stderr(std::fs::File::create(&warnings).unwrap().into());
    let done = old.machine.done(&["enroll", "--cancel-ticket", &cancelled]);
    assert!(done["note"].is_string(), "{done}");
    let (_absent, absent_daemon, absent_id, _) = old.enroll_person();
    absent_daemon.stop();
    let (carol, carol_daemon, carol_id, _) = old.enroll_person();
    let before = [&ada, &bob, &carol, &erin].map(home);
    let lost = open_between(&carol, &erin, &erin_id);
    let gone = acknowledged(&carol, &lost, "after the backup");
    hears(&erin, &gone);
    succeeds(
        &old.machine,
        "heads",
        &old.directory,
        &["--to", text(&heads)],
    );
    old.machine.expel(&dave_id);
    running.lose();

    let mut machine = Machine::with_id("b");
    let directory = machine.disk.path().join("server");
    machine.state = directory.join("operator");
    let from = ["--from", text(&backup), "--witnessed", text(&heads)];
    let said = succeeds(&machine, "restore", &directory, &from);
    assert!(said.contains("server resume"), "{said}");
    // A storage loss between copying the primary and reconciling its files.
    let id = space.parse::<rtk_types::SpaceId>().unwrap();
    let files = directory
        .join("broker/blobs")
        .join(data_encoding::HEXLOWER.encode(id.as_bytes()));
    let file = std::fs::read_dir(files)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.join("sealed").exists() && !path.join("cards").exists())
        .unwrap();
    let reference = file.file_name().unwrap().to_str().unwrap().to_owned();
    std::fs::remove_dir_all(file).unwrap();
    // Two servers would act for one organization, and nothing here can tell that the other is gone.
    // So whoever only tries a backup out does not push the server aside.
    let run = ["server", "run", "--dir", text(&directory)];
    let said = refuses(&machine, rtkd(), &run);
    assert!(said.contains("server resume"), "{said}");
    let (resumed, said) = step(&machine, "resume", &directory, &[]);
    assert!(!resumed && said.contains("--original-is-gone"), "{said}");
    // The store answers with what it held when the backup was made, as if nothing had come since.
    let gone_for_good = ["--original-is-gone"];
    let whole = store.fake.objects.lock().unwrap().clone();
    let mut put_back = 0;
    for (name, object) in &earlier {
        if name.ends_with("/head") && whole[name].0 != object.0 {
            let mut objects = store.fake.objects.lock().unwrap();
            objects.insert(name.clone(), object.clone());
            put_back += 1;
        }
    }
    assert!(put_back > 0, "something happened after the backup");
    let (resumed, said) = step(&machine, "resume", &directory, &gone_for_good);
    assert!(
        !resumed
            && said.contains("do not show that nothing is missing")
            && said.contains("retry `rtkd server resume --dir DIR --original-is-gone`")
            && !said.contains("restore the backup again"),
        "{said}"
    );
    *store.fake.objects.lock().unwrap() = whole;
    let said = succeeds(&machine, "resume", &directory, &gone_for_good);
    assert!(!said.contains("previous return"), "{said}");
    assert!(said.contains("Enrolled after the backup: 2."), "{said}");
    assert!(
        said.contains("Files withheld")
            && said.contains("Missing files (1)")
            && said.contains("Cleanup deferred through"),
        "{said}"
    );
    assert!(!said.contains(&reference), "{said}");
    let new = Server {
        machine,
        directory,
        fingerprint: old.fingerprint.clone(),
    };
    let running = new.run();
    assert_eq!(home(&new.machine), original);
    // No session or identity card from this post-backup member at the replacement.
    new.machine.expel(&absent_id);

    // Members go on by themselves. What the old server had taken arrives, once.
    let ada_daemon = ada.daemon();
    let bob_daemon = bob.daemon();
    hears_once(&bob, &waiting);
    say(&ada, &space, "after the loss");
    hears_once(&bob, "after the loss");
    say(&bob, &space, "still the same conversation");
    hears_once(&ada, "still the same conversation");
    hears_once(&bob, "before the backup");
    assert_eq!([&ada, &bob, &carol, &erin].map(home), before);
    // Whoever was removed stays out, and no invitation of the lost server works.
    // A proven removal may already be complete on the first read.
    ada.wait_for(&["security", "readers", &with_dave], |readers| {
        let roster = readers["answer"]["confidentiality"]["roster"].as_array()?;
        let remains =
            |principal: &str| roster.iter().any(|member| member["principal"] == principal);
        (remains(&ada_id) && !remains(&dave_id)).then_some(())
    });
    // A disconnected daemon still queues locally. It cannot report broker acceptance.
    let sent = dave.rtk(&["send", "--space", &with_dave, "--text", "let me in"]);
    assert_eq!(sent["reply"]["outcome"], "durably-queued", "{sent}");
    for invitation in [&left_open, &cancelled] {
        let stranger = new.join();
        let refused = stranger.rtk(&["--start-daemon", "enroll", "--ticket", invitation]);
        assert_eq!(refused["reply"]["outcome"], "not-admitted", "{refused}");
    }
    // Somebody new comes in, under a log that both witnesses sign again.
    let (frank, frank_daemon, _) = new.enroll_agent();
    let direct = open_direct(&frank, &bob_id);
    say(&frank, &direct, "I am new here");
    hears_once(&bob, "I am new here");
    assert_eq!(found(&ada, "let me in"), Vec::<Value>::new());

    // Carol and Erin, two people, wrote after the backup. The server lost that, and both are told, keep what they
    // have, and go on in a new conversation.
    for machine in [&carol, &erin] {
        let deadline = Instant::now() + Duration::from_secs(90);
        while open_loss(machine, &lost).is_none() {
            assert!(Instant::now() < deadline, "nobody told them of the loss");
            std::thread::sleep(Duration::from_millis(500));
        }
        let sent = machine.rtk(&["send", "--space", &lost, "--text", "is anybody there"]);
        let reason = sent["reply"]["reason"].as_str().unwrap();
        assert!(
            reason.contains("restored from a backup") || reason.contains("lost part"),
            "{sent}"
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut quiet = 0;
        // The loss of the space shows only once the one of the device is taken.
        while quiet < 10 {
            assert!(Instant::now() < deadline, "the losses do not end");
            match open_loss(machine, &lost) {
                Some(loss) => {
                    quiet = 0;
                    assert!(
                        loss["guidance"]
                            .as_str()
                            .unwrap()
                            .contains("acknowledge-regression")
                    );
                    let mut step = json!({"step": "acknowledge-regression"});
                    if loss["scope"] == "space" {
                        step["space"] = json!(lost);
                    }
                    takes_loss(machine, step);
                }
                None => quiet += 1,
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        hears_once(machine, &gone);
    }
    // The restored conversation still exists. The missing interval must
    // cover the actual message Erin read and exclude the one in the backup.
    // Ask for a live authority refresh instead of waiting for the periodic one.
    // The declaration itself may be held. Check the daemon's signed-head
    // warning too, since the cursor alone could produce the recovery report.
    let args = json!({"space": shortened}).to_string();
    erin.rtk(&["egress", "refresh", "--args", &args]);
    let recovery = ["space", "recovery", &shortened];
    let loss = erin.wait_for(&recovery, |status| {
        assert!(status["contradiction"].is_null(), "{status}");
        status["broker_regressions"]
            .as_array()?
            .iter()
            .find(|loss| loss["scope"] == "space")
            .cloned()
    });
    assert!(
        std::fs::read_to_string(warnings)
            .unwrap()
            .lines()
            .any(
                |line| line.contains("broker-record-regressed: shorter signed burn coverage")
                    && line.contains(&shortened)
            ),
        "no shorter signed head for {shortened}"
    );
    let end = loss["broker"].as_u64().unwrap();
    assert!(
        kept <= end && end < seen && seen <= loss["held"].as_u64().unwrap(),
        "{loss}"
    );
    assert!(loss["acknowledged_at"].is_null());
    assert!(
        loss["guidance"]
            .as_str()
            .unwrap()
            .contains("acknowledge-regression")
    );
    let sent = erin.rtk(&["send", "--space", &shortened, "--text", "stay here"]);
    assert_eq!(sent["reply"]["outcome"], "durably-queued", "{sent}");
    assert!(
        sent["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("lost part"),
        "{sent}"
    );
    takes_loss(
        &erin,
        json!({"step":"acknowledge-regression", "space":shortened}),
    );
    assert!(open_loss(&erin, &shortened).is_none());
    hears_once(&erin, &extra);
    let again = open_between(&carol, &erin, &erin_id);
    assert_ne!(again, lost, "the server cannot go on with what it lost");
    say(&carol, &again, "where were we");
    hears_once(&erin, "where were we");
    say(&erin, &again, "back in touch");
    hears_once(&carol, "back in touch");

    // Once Carol's daemon was back, the operator knows her and can remove her.
    let expel = ["enroll", "--expel", &carol_id];
    let deadline = Instant::now() + Duration::from_secs(150);
    while new.machine.rtk(&expel)["reply"]["outcome"] != "ceremony-required" {
        assert!(Instant::now() < deadline, "{}", new.machine.rtk(&expel));
        std::thread::sleep(Duration::from_secs(2));
    }
    new.machine.expel(&carol_id);
    // And the server can be lost once more.
    let to = ["--to", text(&heads)];
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        let (copied, said) = step(&new.machine, "heads", &new.directory, &to);
        if copied {
            break;
        }
        assert!(Instant::now() < deadline, "{said}");
        std::thread::sleep(Duration::from_secs(2));
    }

    // The old machine turns up again. It is told that it is not the server any more, and what it
    // tried changes nothing for the one that is.
    running.stop();
    let run = ["server", "run", "--dir", text(&old.directory)];
    let said = refuses(&old.machine, rtkd(), &run);
    assert!(said.contains("went on without it"), "{said}");
    let running = new.run();
    assert_eq!(home(&new.machine), original);
    say(&ada, &space, "the old one came and went");
    hears_once(&bob, "the old one came and went");

    for service in [
        ada_daemon,
        bob_daemon,
        carol_daemon,
        dave_daemon,
        erin_daemon,
        frank_daemon,
        running,
    ] {
        service.stop();
    }
    drop(witnesses);
}

/// §19: a server that began with its journals on its own disk moves them into a store and then
/// survives the loss of that disk. A move that stopped before the switch leaves it as it was.
#[test]
fn an_existing_server_moves_its_journals_into_a_store_and_comes_back() {
    let store = ObjectStore::serve();
    store.readable_by(0o600);
    let tables = store.tables();
    let mut old = Server::set_up_for(
        Machine::with_id("a"),
        rtk_testkit::free_port(),
        "example.org",
    );
    let witnesses = watched(&mut old);
    let running = old.run();
    let (_, before, _, _) = old.enroll_person();
    before.stop();
    // One member is away when a message is deleted. The proof of that has to come along.
    let (writer, writing, _) = old.enroll_agent();
    let (reader, reading, id) = old.enroll_agent();
    let space = open_direct(&writer, &id);
    say(&writer, &space, "deleted before the move");
    hears_once(&reader, "deleted before the move");
    let message = &found(&reader, "deleted before the move")[0]["message"];
    reading.stop();
    let burn = json!({"message": message, "preserve_for_report": false});
    writer.done(&["burn", "--args", &burn.to_string()]);
    writing.stop();
    let to = ["--to", text(&tables), "--backup-retention-days", "21"];
    let (moved, said) = step(&old.machine, "journals", &old.directory, &to);
    assert!(!moved && said.contains("stop it first"), "{said}");
    running.stop();

    let undeclared = step(&old.machine, "journals", &old.directory, &to[..2]);
    assert!(!undeclared.0 && undeclared.1.contains("--backup-retention-days"));
    let configuration = old.directory.join("broker/broker.toml");
    let local = std::fs::read_to_string(&configuration).unwrap();
    let interrupted = old
        .machine
        .command(rtkd())
        .args(["server", "journals", "--dir", text(&old.directory)])
        .args(to)
        .env("RTK_FAILPOINTS", "server.journals.copied=error")
        .output()
        .unwrap();
    assert!(!interrupted.status.success());
    assert_eq!(std::fs::read_to_string(&configuration).unwrap(), local);
    // It goes on by itself in between, so the store holds only the beginning of its journals.
    let running = old.run();
    let (_, between, _, _) = old.enroll_person();
    between.stop();
    running.stop();
    // A direct broker start can read broker.toml before waiting on the
    // mover's lock. It must not open the old journals once the switch lands.
    let stale = rtk_broker::BrokerConfig::load(&configuration).unwrap();
    succeeds(&old.machine, "journals", &old.directory, &to);
    let refusal = store
        ._runtime
        .block_on(rtk_broker::launch(&stale, false))
        .err()
        .unwrap();
    assert!(
        refusal.to_string().contains("journals changed"),
        "{refusal}"
    );
    let (again, said) = step(&old.machine, "journals", &old.directory, &to);
    assert!(!again && said.contains("already"), "{said}");
    for file in ["authority.db", "evidence.db"] {
        std::fs::remove_file(old.directory.join("broker").join(file)).unwrap();
    }

    // Another server's journals are not mixed with these.
    let other = Server::set_up_for(Machine::new(), rtk_testkit::free_port(), "example.net");
    let (mixed, said) = step(&other.machine, "journals", &other.directory, &to);
    assert!(!mixed, "{said}");

    let running = old.run();
    let reading = reader.daemon();
    loses(&reader, "deleted before the move");
    reading.stop();
    let away = tempfile::tempdir().unwrap();
    let (backup, heads) = (away.path().join("backup"), away.path().join("heads"));
    succeeds(
        &old.machine,
        "backup",
        &old.directory,
        &["--to", text(&backup)],
    );
    let (_, after, _, _) = old.enroll_person();
    after.stop();
    copies_heads(&old, &heads);
    running.lose();

    let mut machine = Machine::with_id("b");
    let directory = machine.disk.path().join("server");
    machine.state = directory.join("operator");
    let from = ["--from", text(&backup), "--witnessed", text(&heads)];
    succeeds(&machine, "restore", &directory, &from);
    let said = succeeds(&machine, "resume", &directory, &["--original-is-gone"]);
    assert!(said.contains("Enrolled after the backup: 1."), "{said}");
    drop(witnesses);
}

/// Copy what the witnesses signed last as soon as they signed the newest entries.
fn copies_heads(server: &Server, heads: &Path) {
    let deadline = Instant::now() + Duration::from_secs(150);
    loop {
        let to = ["--to", text(heads)];
        let (copied, said) = step(&server.machine, "heads", &server.directory, &to);
        if copied {
            return;
        }
        assert!(Instant::now() < deadline, "{said}");
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// §7.6, §19: the operator changed the witnesses after the last backup. The change is signed and
/// lies beside the heads, so the backup follows it to what the new witnesses signed.
#[test]
fn a_backup_from_before_new_witnesses_follows_the_signed_change() {
    let store = ObjectStore::serve();
    store.readable_by(0o600);
    let tables = store.tables();
    let journals = ["--journals", text(&tables), "--backup-retention-days", "21"];
    let mut old = Server::set_up_with(
        Machine::with_id("a"),
        rtk_testkit::free_port(),
        "example.org",
        &journals,
    );
    let first = watched(&mut old);
    let away = tempfile::tempdir().unwrap();
    let (backup, heads) = (away.path().join("backup"), away.path().join("heads"));
    let running = old.run();
    let (_, ada_daemon, ada_id) = old.enroll_agent();
    ada_daemon.stop();
    succeeds(
        &old.machine,
        "backup",
        &old.directory,
        &["--to", text(&backup)],
    );
    running.stop();
    let before = old.fingerprint.clone();
    let second = watched(&mut old);
    drop(first);
    assert_ne!(old.fingerprint, before);
    let running = old.run();
    old.machine.expel(&ada_id);
    copies_heads(&old, &heads);
    running.lose();

    let mut machine = Machine::with_id("b");
    let directory = machine.disk.path().join("server");
    machine.state = directory.join("operator");
    // Somebody else's list of changes is refused before anything is made.
    let changes = heads.join("witness-changes.rce");
    let signed = std::fs::read(&changes).unwrap();
    let mut altered = signed.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    std::fs::write(&changes, altered).unwrap();
    let from = ["--from", text(&backup), "--witnessed", text(&heads)];
    let (restored, said) = step(&machine, "restore", &directory, &from);
    assert!(!restored, "{said}");
    std::fs::write(&changes, signed).unwrap();
    succeeds(&machine, "restore", &directory, &from);
    succeeds(&machine, "resume", &directory, &["--original-is-gone"]);
    let named = machine.rtk(&["connect", text(&directory.join("connection.toml"))]);
    assert_eq!(
        named["connection"]["fingerprint"],
        old.fingerprint.as_str(),
        "members are sent to the same witnesses"
    );
    drop(second);
}

/// Wait for a verified copy at the other server. The totals come from the
/// owner's independently witnessed heads, never from the replica being tested.
fn mirrored(peer: &Server, owner: &Server, heads: &Path, after: u64) -> u64 {
    let connection = rtkd_core::connection::read(&owner.directory.join("connection.toml")).unwrap();
    let state = peer.directory.join("broker");
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let (copied, note) = step(
            &owner.machine,
            "heads",
            &owner.directory,
            &["--to", text(heads)],
        );
        if copied {
            let path = std::fs::read_dir(heads)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|file| {
                    file.extension().is_some_and(|ext| ext == "rce")
                        && !text(file).ends_with(".audit.rce")
                })
                .unwrap();
            let snapshot: rtk_broker::WitnessedHeads =
                rtk_codec::from_slice(&std::fs::read(path).unwrap()).unwrap();
            let [authority, evidence] = [snapshot.authority, snapshot.evidence]
                .map(|heads| heads.iter().map(|h| h.journal_head.position).sum::<u64>());
            if authority > after
                && let Ok([a, e]) = rtk_broker::mirror::inspect(&state, &connection.broker.broker)
                && a >= authority
                && e >= evidence
            {
                return a;
            }
        }
        assert!(
            Instant::now() < deadline,
            "waiting for partner to mirror past {after}: {note}"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// An ordinary backup predates a new enrollment. Only the lost server
/// resumes. Its partner keeps running with its earlier view of the journals.
#[test]
fn a_partner_recognizes_the_server_resumed_from_an_older_backup() {
    let store = ObjectStore::serve();
    store.readable_by(0o600);
    let tables = store.tables();
    let journals = ["--journals", text(&tables), "--backup-retention-days", "21"];
    let mut old = Server::set_up_with(
        Machine::with_id("a"),
        rtk_testkit::free_port(),
        "example.org",
        &journals,
    );
    let mut peer = Server::set_up_for(Machine::new(), rtk_testkit::free_port(), "example.net");
    let _watching = [watched(&mut old), watched(&mut peer)];
    let [running, other] = peer_operators(&old, &peer);
    let (visitor, visitor_daemon, id) = partner_member(&old);
    let (host, host_daemon, _) = partner_member(&peer);
    // Keep the conversation at the surviving sequencer. We are testing a
    // change of the other server's journal origin, not lost space history.
    let space = open_between(&host, &visitor, &id);
    say(&host, &space, "before the server was lost");
    hears_once(&visitor, "before the server was lost");
    visitor_daemon.stop();

    let disk = tempfile::tempdir().unwrap();
    let backup = disk.path().join("backup");
    let heads = disk.path().join("heads");
    succeeds(
        &old.machine,
        "backup",
        &old.directory,
        &["--to", text(&backup)],
    );
    let (_, later, _, _) = old.enroll_person();
    later.stop();
    let before = mirrored(&peer, &old, &heads, 0);
    running.lose();
    let fingerprint = old.fingerprint.clone();
    drop(old);

    let mut machine = Machine::with_id("b");
    let directory = machine.disk.path().join("server");
    machine.state = directory.join("operator");
    let from = ["--from", text(&backup), "--witnessed", text(&heads)];
    succeeds(&machine, "restore", &directory, &from);
    let resumed = succeeds(&machine, "resume", &directory, &["--original-is-gone"]);
    assert!(
        resumed.contains("Enrolled after the backup: 1."),
        "{resumed}"
    );
    let new = Server {
        machine,
        directory,
        fingerprint,
    };
    let service = new.run();
    let visitor_daemon = visitor.daemon();
    say(&host, &space, "a visitor comes back");
    hears_once(&visitor, "a visitor comes back");
    say(&visitor, &space, "from the replacement server");
    hears_once(&host, "from the replacement server");
    let (_, another, _, _) = new.enroll_person();
    another.stop();
    mirrored(&peer, &new, &disk.path().join("later-heads"), before);
    for process in [visitor_daemon, host_daemon, service, other] {
        process.stop();
    }
}

#[test]
fn a_partner_returns_the_journals_after_both_disk_and_bucket_are_lost() {
    let store = ObjectStore::serve();
    store.readable_by(0o600);
    let tables = store.tables();
    let mut owner = Server::set_up_with(
        Machine::new(),
        rtk_testkit::free_port(),
        "example.org",
        &["--journals", text(&tables), "--backup-retention-days", "21"],
    );
    let mut holder = Server::set_up_for(Machine::new(), rtk_testkit::free_port(), "example.net");
    let _watching = [watched(&mut owner), watched(&mut holder)];
    let [running, holding] = peer_operators(&owner, &holder);
    let (writer, writing, _) = owner.enroll_agent();
    let (reader, reading, id) = owner.enroll_agent();
    let space = open_direct(&writer, &id);
    say(&writer, &space, "remove this after the snapshot");
    hears_once(&reader, "remove this after the snapshot");
    let message = &found(&reader, "remove this after the snapshot")[0]["message"];
    reading.stop();
    let away = tempfile::tempdir().unwrap();
    let backup = away.path().join("backup");
    let heads = away.path().join("heads");
    succeeds(
        &owner.machine,
        "backup",
        &owner.directory,
        &["--to", text(&backup)],
    );
    // Compare the holding server's verified count to the independently
    // copied witnessed positions, waiting for publication after enrollment.
    let wait_for_mirror = |server: &Server, previous: u64, file: &str| {
        let deadline = Instant::now() + Duration::from_secs(180);
        loop {
            let (copied, why) = step(
                &server.machine,
                "heads",
                &server.directory,
                &["--to", text(&heads)],
            );
            let (ok, said) = step(
                &holder.machine,
                "mirror",
                &holder.directory,
                &["--owner", "peer.example.org"],
            );
            if copied && ok && heads.join(file).is_file() {
                let snapshot: rtk_broker::WitnessedHeads =
                    rtk_codec::from_slice(&std::fs::read(heads.join(file)).unwrap()).unwrap();
                let count = snapshot
                    .authority
                    .iter()
                    .map(|h| h.journal_head.position)
                    .sum::<u64>();
                if count > previous && said.contains(&format!("authority={count} ")) {
                    let (_, status) = step(&server.machine, "check", &server.directory, &[]);
                    if status.contains("Journal mirror peer.example.net")
                        && status.contains("caught up")
                    {
                        return count;
                    }
                }
            }
            assert!(
                Instant::now() < deadline,
                "previous={previous} {said} {why}"
            );
            std::thread::sleep(Duration::from_secs(2));
        }
    };
    let before = wait_for_mirror(&owner, 0, "heads.rce");
    // The burn notice has a position beyond an ordinary message the partner
    // cannot return. Only this space should close when its journal is replayed.
    acknowledged(&writer, &space, "absent from the backup and the journal");
    let burn = json!({"message": message, "preserve_for_report": false});
    writer.done(&["burn", "--args", &burn.to_string()]);
    writing.stop();
    let (_member, daemon, _, _) = owner.enroll_person();
    daemon.stop();
    let after = wait_for_mirror(&owner, before, "heads.rce");
    let package = away.path().join("sealed");
    succeeds(
        &holder.machine,
        "mirror",
        &holder.directory,
        &["--owner", "peer.example.org", "--to", text(&package)],
    );
    running.lose();
    store.fake.objects.lock().unwrap().clear();
    let mut machine = Machine::new();
    let directory = machine.disk.path().join("server");
    machine.state = directory.join("operator");
    succeeds(
        &machine,
        "restore",
        &directory,
        &["--from", text(&backup), "--witnessed", text(&heads)],
    );
    let (ok, said) = step(
        &machine,
        "resume",
        &directory,
        &["--from-peer", "peer.example.net"],
    );
    assert!(!ok && said.contains("--original-is-gone"), "{said}");
    let n = std::fs::metadata(&package).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&package)
        .unwrap()
        .set_len(n - 1)
        .unwrap();
    let (ok, said) = step(
        &machine,
        "resume",
        &directory,
        &["--original-is-gone", "--from-mirror", text(&package)],
    );
    assert!(!ok && said.contains("position"), "{said}");
    assert!(store.fake.objects.lock().unwrap().is_empty());
    let said = succeeds(
        &machine,
        "resume",
        &directory,
        &["--original-is-gone", "--from-peer", "peer.example.net"],
    );
    assert!(said.contains("Enrolled after the backup: 1."), "{said}");
    assert!(said.contains("witnessed positions"), "{said}");
    assert!(
        said.contains(&format!(
            "{space}: first missing or conflicting message at "
        )),
        "{said}"
    );
    let summary = std::fs::read_to_string(directory.join("broker/partner-return.txt")).unwrap();
    let gaps = std::fs::read_to_string(directory.join("broker/partner-gaps.txt")).unwrap();
    assert!(
        said.contains(&summary) && summary.contains("additional entries"),
        "{said}"
    );
    assert!(
        said.contains("Evidence gaps recorded during this return: 0"),
        "{said}"
    );
    assert!(gaps.is_empty(), "no attempts were made: {gaps}");
    assert!(!store.fake.objects.lock().unwrap().is_empty());
    let restored = Server {
        machine,
        directory,
        fingerprint: owner.fingerprint,
    };
    let running = restored.run();
    // The partner returned the proof of the deletion too, and the member that was away checks it.
    let reading = reader.daemon();
    loses(&reader, "remove this after the snapshot");
    reading.stop();
    let (_other, daemon, _, _) = restored.enroll_person();
    daemon.stop();
    // The same partner continues from the old copy after the owner changes log origin.
    wait_for_mirror(&restored, after, "heads-2.rce");
    running.stop();
    holding.stop();
}
