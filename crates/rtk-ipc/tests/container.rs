//! An installed Windows service runs in an AppContainer (PRD §17.5). What it does to its
//! directories and pipes on the way to readiness, tried in real containers.
#![cfg(windows)]
use rtk_crypto::private_fs;
use rtk_ipc::{PeerListener, connect_stream, current_user_id, read_frame, write_frame};
use std::{
    fs::File,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use win_custody::{
    AppContainerAccess, AppContainerProfile, Job, JobLimits, Launch, ProcessAccess, anonymous_pipe,
};

const ROLE: &str = "RTK_TEST_CONTAINED_ROLE";
const PLACE: &str = "RTK_TEST_CONTAINED_PLACE";
const SERVER: &str = "Ratatoskr.test.server";
const CLIENT: &str = "Ratatoskr.test.client";
/// An account that no process here runs as, in whose name the client knows the server.
const ACCOUNT: &str = "S-1-5-80-1-2-3-4-5";
const LIMIT: Duration = Duration::from_secs(60);

fn socket(place: &Path) -> PathBuf {
    place.join("server").join("closed").join("rtkd.sock")
}
fn door(place: &Path) -> PathBuf {
    place.join("server").join("door.sock")
}

async fn hear(path: &Path) -> Vec<u8> {
    let mut stream = connect_stream(path)
        .await
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    println!("connected to {}", path.display());
    read_frame(&mut stream, 64).await.unwrap()
}

async fn answer(path: &Path, times: usize, ready: impl FnOnce()) {
    let listener = PeerListener::bind(path, current_user_id())
        .await
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    ready();
    for caller in 1..=times {
        let (mut stream, _) = listener.accept().await.unwrap();
        println!("caller {caller} is connected");
        write_frame(&mut stream, b"served", 64).await.unwrap();
        // The pipe's end must not overtake what was just written.
        let _ = read_frame(&mut stream, 64).await;
        println!("caller {caller} has gone");
    }
}

/// What the two containers run. Without a role it is only an empty test.
#[tokio::test]
async fn contained_part() {
    let (Ok(role), Some(place)) = (std::env::var(ROLE), std::env::var_os(PLACE)) else {
        return;
    };
    let place = PathBuf::from(place);
    assert!(private_fs::in_container());
    if role == "client" {
        // It may not look into the directory that the pipe is named by.
        let closed = socket(&place);
        let refused = std::fs::read_dir(closed.parent().unwrap()).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        rtk_ipc::contained(ACCOUNT, SERVER, &place.join("server"));
        assert_eq!(hear(&closed).await, b"served");
        return;
    }

    // The service's log comes first, and makes the state directory on its way.
    let state = place.join("server").join("state");
    private_fs::directory(state.join(".ratatoskr-logs")).unwrap();
    rtk_ipc::ensure_secure_socket_dir(&state).unwrap();
    let named = private_fs::canonical(&state).unwrap();
    assert!(named.ends_with(r"server\state"), "{}", named.display());
    drop(private_fs::create(state.join("file")).unwrap());
    private_fs::open(state.join("file")).unwrap();
    tempfile::tempfile_in(&state).unwrap();
    tempfile::tempfile().unwrap();
    // A broker holds its state by a directory among the temporary files, and one beside its own.
    for above in [std::env::temp_dir(), place.join("server")] {
        private_fs::directory(above.join("held"))
            .unwrap_or_else(|error| panic!("{}: {error}", above.display()));
    }

    // One that others may use is still refused, by name.
    let open = place.join("server").join("open");
    let error = rtk_ipc::ensure_secure_socket_dir(&open)
        .unwrap_err()
        .to_string();
    assert!(error.contains(r"server\open"), "{error}");

    // Who administers the computer is told by the process outside: a container may not ask.
    for (name, expected) in [("administrator", true), ("standard", false)] {
        let account = std::fs::read_to_string(place.join("server").join(name)).unwrap();
        println!("asked here: {:?}", rtk_ipc::administers(&account));
        assert_eq!(
            rtk_ipc::door::administers(&account).await.unwrap(),
            expected,
            "{name}"
        );
    }

    // Its own broker is a process of its own, which starts in the same container.
    let mut broker = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "contained_part"])
        .env_clear()
        .env("SystemRoot", std::env::var_os("SystemRoot").unwrap())
        .stdin(Stdio::piped())
        .stdout(private_fs::nowhere())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    assert!(broker.wait().unwrap().success());

    // Programs outside reach what it listens on through the process that started it.
    let listening = rtk_ipc::listen((Ipv4Addr::LOCALHOST, 0).into())
        .await
        .unwrap();
    let socket = socket(&place);
    let pipe = answer(&socket, 2, || {
        let address = place.join("server").join("address");
        std::fs::write(&address, listening.address.to_string()).unwrap();
        std::fs::rename(address, place.join("server").join("ready")).unwrap();
    });
    let loopback = async {
        let (mut caller, _) = listening.socket.accept().await.unwrap();
        caller.write_all(b"served").await.unwrap();
        caller.shutdown().await.unwrap();
    };
    tokio::join!(pipe, loopback);
}

fn permit(path: &Path, grants: &[String]) {
    std::fs::create_dir(path).unwrap();
    let mut command = Command::new("icacls.exe");
    command.arg(path).args(["/inheritance:r", "/grant"]);
    assert!(command.args(grants).output().unwrap().status.success());
}

/// The SID of this computer's built-in account with the last number `number`.
fn builtin(number: u32) -> String {
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command"])
        .arg(format!(
            "(Get-LocalUser | Where-Object {{ $_.SID.Value.EndsWith('-{number}') }}).SID.Value"
        ))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn start(profile: &AppContainerProfile, job: &Job, program: &Path, place: &Path) -> Contained {
    let (input, lifetime) = anonymous_pipe().unwrap();
    let (output, said) = anonymous_pipe().unwrap();
    let role = if program.ends_with("server.exe") {
        "server"
    } else {
        "client"
    };
    let process = Launch::new(program)
        .args(["--exact", "contained_part", "--nocapture"])
        .app_container(profile)
        .env(ROLE, role)
        .env(PLACE, place)
        .env(rtk_ipc::door::DOOR, door(place))
        .stdin(&input)
        .stdout(&said)
        .stderr(&said)
        .spawn_in_job(job)
        .unwrap();
    let text = std::thread::spawn(move || std::io::read_to_string(File::from(output)).unwrap());
    Contained {
        process,
        text,
        _lifetime: lifetime,
    }
}
struct Contained {
    process: win_custody::Process,
    text: std::thread::JoinHandle<String>,
    _lifetime: std::os::windows::io::OwnedHandle,
}
impl Contained {
    fn finish(self, name: &str) {
        self.process.wait(Some(LIMIT)).unwrap();
        let code = self.process.exit_code().unwrap();
        if code.is_none() {
            self.process.terminate(1).unwrap();
        }
        let text = self.text.join().unwrap();
        assert_eq!(code, Some(0), "{name}: {text}");
    }
}

#[tokio::test]
async fn a_contained_service_makes_its_directories_and_reaches_the_process_outside() {
    contained_service(false).await;
}

/// The proof of the system install shows the same with the installed services. This one is quicker to
/// try, where a program can be started as a service is.
// Waiting for a contained process must not keep a pipe of this one from closing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "has to run in session 0, where services are"]
async fn a_contained_service_is_reached_by_another_and_from_outside() {
    let own = win_custody::Process::open(std::process::id(), ProcessAccess::QueryLimited).unwrap();
    assert_eq!(own.session_id().unwrap(), 0);
    contained_service(true).await;
}

async fn contained_service(reached: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let place = private_fs::canonical(tmp.path()).unwrap();
    let place = PathBuf::from(place.to_str().unwrap().trim_start_matches(r"\\?\"));
    let account = rtk_ipc::current_account().unwrap();
    let server = AppContainerProfile::create_or_open(SERVER, SERVER, "test").unwrap();
    let client = AppContainerProfile::create_or_open(CLIENT, CLIENT, "test").unwrap();

    // As the installer leaves a service's directory: more may use it than the service itself.
    let all = "*S-1-15-2-1:(OI)(CI)F".to_owned();
    let own = format!("*{account}:(OI)(CI)F");
    let administrators = "*S-1-5-32-544:(OI)(CI)F".to_owned();
    permit(
        &place.join("server"),
        &[administrators.clone(), own.clone(), all.clone()],
    );
    permit(
        &place.join("server").join("open"),
        &[administrators, own.clone(), all],
    );
    // Two accounts that every Windows has, by their last number: the built-in administrator and guest.
    for (name, number) in [("administrator", 500), ("standard", 501)] {
        let account = builtin(number);
        assert_eq!(rtk_ipc::administers(&account).unwrap(), number == 500);
        std::fs::write(place.join("server").join(name), account).unwrap();
    }
    let only = format!("*{}:(OI)(CI)F", server.sid_string().unwrap());
    permit(&place.join("server").join("closed"), &[own, only]);

    let own_program = std::env::current_exe().unwrap();
    let program = |name: &str, profile: &AppContainerProfile| {
        let path = place.join(name);
        std::fs::copy(&own_program, &path).unwrap();
        profile
            .grant_path(&path, AppContainerAccess::ReadExecute)
            .unwrap();
        path
    };
    let job = Job::create(&JobLimits::new().kill_on_close(true)).unwrap();
    rtk_ipc::contained(&account, SERVER, &place.join("server"));
    let (serving, door_path) = (program("server.exe", &server), door(&place));
    let door = PeerListener::bind(&door_path, current_user_id())
        .await
        .unwrap();
    let door = tokio::spawn(rtk_ipc::door::serve(door));
    let running = start(&server, &job, &serving, &place);
    let ready = place.join("server").join("ready");
    let deadline = std::time::Instant::now() + LIMIT;
    while !ready.exists() && running.process.exit_code().unwrap().is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "the contained server is not ready"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !ready.exists() {
        running.finish("server");
        panic!("the contained server ended early");
    }
    let address = std::fs::read_to_string(ready).unwrap();
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut said = String::new();
    stream.read_to_string(&mut said).await.unwrap();
    assert_eq!(said, "served");

    if reached {
        assert_eq!(hear(&socket(&place)).await, b"served");
        start(&client, &job, &program("client.exe", &client), &place).finish("client");
        running.finish("server");
    } else {
        running.process.terminate(1).unwrap();
        running.process.wait(Some(LIMIT)).unwrap();
    }
    door.abort();
    server.delete().unwrap();
    client.delete().unwrap();
}
