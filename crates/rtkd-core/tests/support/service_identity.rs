//! Real UID/IPC proof as root in a private mount namespace: this host's, or an unprivileged user
//! namespace's with a range of subordinate users. Never edits the host account DB.
use super::*;
use nix::unistd::{Gid, Uid, chown};
use rand_core::SeedableRng;
use std::{
    fs,
    io::BufRead,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::Path,
    process::{Command, Stdio},
};

const CUSTODIAN: u32 = 61101;
const ENDPOINT: u32 = 61102;
const OTHER: u32 = 61103;

pub fn run() {
    let executable = std::env::current_exe().unwrap();
    let mut fixture = if nix::unistd::geteuid().is_root() {
        Command::new(executable)
    } else if let Some(fixture) = crate::installation::namespace_root(&executable) {
        fixture
    } else {
        println!(
            "service separation positive/0750/wrong-account tests skipped: need root, or a user namespace with subordinate users"
        );
        return;
    };
    assert!(fixture.arg("service-fixture").status().unwrap().success());
}

pub fn dispatch(args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        Some("service-fixture") => fixture(),
        Some("service-observe" | "service-connect") => {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(5), peer(args))
                        .await
                        .unwrap();
                });
        }
        _ => return false,
    }
    true
}

fn fixture() {
    use nix::{
        mount::{MsFlags, mount},
        sched::{CloneFlags, unshare},
    };
    unshare(CloneFlags::CLONE_NEWNS).expect("root fixture needs mount namespace privileges");
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let passwd = root.path().join("passwd");
    fs::write(&passwd, format!("root:x:0:0::/:/usr/bin/nologin\nrtk-custodian-endpoint:x:{CUSTODIAN}:{CUSTODIAN}::/:/usr/bin/nologin\nrtk-endpoint:x:{ENDPOINT}:{ENDPOINT}::/:/usr/bin/nologin\nother-service:x:{OTHER}:{OTHER}::/:/usr/bin/nologin\n")).unwrap();
    fs::set_permissions(&passwd, fs::Permissions::from_mode(0o644)).unwrap();
    mount(
        Some(passwd.as_path()),
        "/etc/passwd",
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .unwrap();
    // The repository may be under a private home directory. All child UIDs can execute this copy.
    let executable = root.path().join("processes");
    fs::copy("/proc/self/exe", &executable).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    for (index, (uid, mode, expected)) in [
        (CUSTODIAN, 0o700, true),
        (CUSTODIAN, 0o750, false),
        (OTHER, 0o700, false),
    ]
    .into_iter()
    .enumerate()
    {
        let directory = root.path().join(index.to_string());
        fs::create_dir(&directory).unwrap();
        chown(
            &directory,
            Some(Uid::from_raw(ENDPOINT)),
            Some(Gid::from_raw(ENDPOINT)),
        )
        .unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o711)).unwrap();
        let store = directory.join("keys");
        fs::create_dir(&store).unwrap();
        chown(&store, Some(Uid::from_raw(uid)), Some(Gid::from_raw(uid))).unwrap();
        fs::set_permissions(&store, fs::Permissions::from_mode(mode)).unwrap();
        let socket = directory.join("peer.sock");
        let mut server = Command::new(&executable)
            .arg("service-observe")
            .arg(&socket)
            .arg(&store)
            .arg(uid.to_string())
            .arg(expected.to_string())
            .uid(ENDPOINT)
            .gid(ENDPOINT)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        std::io::BufReader::new(server.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready, "ready\n");
        let client = Command::new(&executable)
            .arg("service-connect")
            .arg(&socket)
            .uid(uid)
            .gid(uid)
            .status()
            .unwrap();
        assert!(client.success());
        assert!(server.wait().unwrap().success());
    }
    nix::mount::umount("/etc/passwd").unwrap();
}

async fn peer(args: &[String]) {
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens
        .mint(&mut rand_chacha::ChaCha20Rng::from_seed([27; 32]))
        .unwrap();
    if args[0] == "service-connect" {
        rtk_ipc::connect_unix_with_server_uid(&args[1], &token, ENDPOINT)
            .await
            .unwrap();
        return;
    }
    let uid = args[3].parse().unwrap();
    let listener =
        rtk_ipc::UnixIpcListener::bind(&args[1], rtk_ipc::PeerAuthorization::new(uid, tokens))
            .await
            .unwrap();
    println!("ready");
    std::io::stdout().flush().unwrap();
    let stream = listener
        .accept()
        .await
        .unwrap()
        .authenticate()
        .await
        .unwrap();
    let result = ServiceSeparation::observe(
        &stream,
        Path::new(&args[2]),
        &rtkd_core::service::Service::Endpoint.custody_account(),
    );
    if args[4] == "true" {
        let proof = result.unwrap();
        let mut host = HostProbe::unsupported(Platform::Linux);
        let context = || ClassContext {
            install: InstallType::System,
            custody: Custody::VerifiedService(&proof),
            ..Default::default()
        };
        assert_eq!(classify(&host, context()).sc.class, CustodianClass::Sc2);
        host.container_detected = true;
        assert_eq!(classify(&host, context()).sc.class, CustodianClass::Sc3);
    } else {
        assert_eq!(result.unwrap_err().outcome(), Outcome::CapabilityAbsent);
    }
}
