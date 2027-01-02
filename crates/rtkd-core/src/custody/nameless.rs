//! The custodian of a FreeBSD installation serves in capability mode, where the kernel refuses every
//! path and every address. Linux has no such mode. So this runs the custodian in a process whose
//! system-call filter refuses the calls that FreeBSD refuses there, and the test itself is the
//! process beside it. It shows that nothing the custodian does here opens anything by name. That
//! the filter and FreeBSD's kernel agree on every call is not shown.
use super::*;
use nix::libc;
use seccompiler::{
    SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
};
use std::{
    collections::BTreeMap,
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::{Command as Program, Stdio},
};

const NAME: &str = "custody::nameless::a_custodian_that_can_name_nothing_goes_on_serving";
const CHILD: &str = "RTK_TEST_NAMELESS_STATE";

/// Refuse what capability mode refuses, in every thread of this process.
fn refuse_names() {
    let mut rules: BTreeMap<libc::c_long, Vec<SeccompRule>> = [
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_chdir,
        libc::SYS_statfs,
        libc::SYS_truncate,
        // Its arguments are behind a pointer, which a filter cannot read.
        libc::SYS_openat2,
    ]
    .into_iter()
    .map(|call| (call, Vec::new()))
    .collect();
    #[cfg(target_arch = "x86_64")]
    rules.extend(
        [
            libc::SYS_open,
            libc::SYS_creat,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_access,
            libc::SYS_unlink,
            libc::SYS_rename,
            libc::SYS_mkdir,
            libc::SYS_rmdir,
            libc::SYS_link,
            libc::SYS_symlink,
            libc::SYS_readlink,
            libc::SYS_chmod,
            libc::SYS_chown,
        ]
        .map(|call| (call, Vec::new())),
    );
    // With an open directory these are allowed, as they are there.
    let from_here = |argument| {
        let here = libc::AT_FDCWD as u32 as u64;
        SeccompRule::new(vec![
            SeccompCondition::new(argument, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, here)
                .unwrap(),
        ])
        .unwrap()
    };
    for call in [
        libc::SYS_openat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_unlinkat,
        libc::SYS_mkdirat,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_readlinkat,
        libc::SYS_fchmodat,
        libc::SYS_fchownat,
        libc::SYS_utimensat,
    ] {
        rules.insert(call, vec![from_here(0)]);
    }
    rules.insert(libc::SYS_renameat, vec![from_here(0), from_here(2)]);
    rules.insert(libc::SYS_renameat2, vec![from_here(0), from_here(2)]);
    rules.insert(libc::SYS_linkat, vec![from_here(0), from_here(2)]);
    let filter: seccompiler::BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    seccompiler::apply_filter_all_threads(&filter).unwrap();
}

/// The custodian's side.
async fn without_names(state: PathBuf) {
    let channel: OwnedFd = std::os::fd::AsFd::as_fd(&std::io::stdin())
        .try_clone_to_owned()
        .unwrap();
    let outside = crate::outside::beside(UnixStream::from(channel));
    let restart = CancellationToken::new();
    let opened = open_role(
        &state,
        None,
        None,
        |build| {
            recorded(
                Err(Error::absent("no record")),
                CustodianClass::Sc3,
                "none",
                build,
            )
        },
        restart.clone(),
    )
    .await
    .unwrap();
    let kept = room::Kept::open(&state).unwrap();
    refuse_names();

    for refused in [
        std::fs::read(state.join("custodian").join("keys.rce")).map(drop),
        std::fs::write(state.join("new"), "").map(drop),
        std::fs::metadata(&state).map(drop),
        std::net::TcpStream::connect(("127.0.0.1", 9)).map(drop),
    ] {
        assert_eq!(
            refused.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    // Each of these is durable before it answers: the store and the key file both take it.
    let custodian = &opened.custodian;
    for at in 1..=50 {
        custodian
            .endpoint_restored(Timestamp::from_millis(at))
            .await
            .unwrap();
    }
    kept.replace("pin", b"kept").unwrap();
    assert_eq!(kept.read("pin").unwrap().unwrap(), b"kept");

    let own = rtk_ipc::current_user_id();
    let mut session = room::Room::open(Path::new("/nowhere"), "creator-")
        .await
        .unwrap();
    session.listen("ingest.sock", &[own]).await.unwrap();
    let mut token = session.readable("ingest.token").await.unwrap();
    std::io::Write::write_all(&mut token, b"token").unwrap();
    let (_, mut log) = tokio::task::spawn_blocking(|| outside.segment())
        .await
        .unwrap()
        .unwrap();
    std::io::Write::write_all(&mut log, b"line\n").unwrap();
    assert!(names().unwrap().resolve("name.invalid").await.is_err());

    // A new custodian is asked for, and the process is to end for it.
    opened.restores.succeed(custodian).await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), restart.cancelled())
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custodian_that_can_name_nothing_goes_on_serving() {
    if let Some(state) = std::env::var_os(CHILD) {
        return without_names(state.into()).await;
    }
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    rtk_ipc::ensure_secure_socket_dir(&state.join("custodian")).unwrap();
    let runtime = directory.path().join("runtime");
    rtk_ipc::ensure_secure_socket_dir(&runtime).unwrap();
    let (near, far) = UnixStream::pair().unwrap();
    let serving = tokio::spawn(crate::outside::tests::answer(far, runtime));
    let ran = tokio::task::spawn_blocking({
        let state = state.clone();
        move || {
            Program::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, state)
                .stdin(OwnedFd::from(near))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(
        ran.status.success(),
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(state.join("custodian/successor.wanted").exists());
    // The process beside it ends with it.
    serving.await.unwrap().unwrap();
}
