//! Real binary entry, re-exec, kernel and IPC paths. Expectations come from PRD §17.5/§12.6.
#![forbid(unsafe_code)]
use rtk_types::{CustodianClass, DelegateClass, EnforcementClass, HasOutcome, Outcome};
use rtkd_core::{Result, platform::*, process::ProcessRole, sandbox::*, supervisor::*};
use std::{
    io::{Read, Write},
    sync::Arc,
    time::Duration,
};

fn main() {
    match reexec_entry() {
        Ok(Some(code)) => std::process::exit(code),
        Ok(None) => {}
        Err(e) => panic!("reexec: {e}"),
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(target_os = "linux")]
    if args.first().is_some_and(|a| a == "agent") {
        agent(&args[1..]);
        return;
    }
    #[cfg(unix)]
    if let Ok(role) = ProcessRole::parse(&args) {
        let bootstrap = read_child_bootstrap(role).expect("bootstrap");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime
            .block_on(run_child(bootstrap, child_body))
            .expect("role body");
        return;
    }
    #[cfg(target_os = "linux")]
    kernel_confinement();
    #[cfg(unix)]
    {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(30), supervisor_lifecycle())
                .await
                .expect("bounded process test");
        });
    }
    println!("processes: real confinement, IPC, crashes and shutdown passed");
}

#[cfg(unix)]
async fn child_body(mut context: RoleContext) -> Result<()> {
    assert!(
        std::env::var_os("HOME").is_none(),
        "parent environment must not cross role boundary"
    );
    context.ready()?;
    loop {
        // Cancellation discards the role's application stream, so partial frames are not reused.
        let command = tokio::select! {_=context.cancellation.cancelled()=>return Ok(()),r=context.channel.recv()=>r?};
        match command.as_slice() {
            b"identity" => {
                context
                    .channel
                    .send(format!("{}:{}", std::process::id(), context.role.name()).as_bytes())
                    .await?
            }
            b"crash" => std::process::exit(23),
            b"clean-exit" => return Ok(()),
            b"wait-for-stop" => {
                context.cancellation.cancelled().await;
                return Ok(());
            }
            _ => context.channel.send(&command).await?,
        }
    }
}
#[cfg(unix)]
async fn supervisor_lifecycle() {
    let executable = std::env::current_exe().unwrap();
    let plan = SupervisorPlan {
        executable,
        children: vec![
            ChildSpec {
                role: ProcessRole::Custodian,
                required: true,
            },
            ChildSpec {
                role: ProcessRole::Broker,
                required: false,
            },
        ],
    };
    let restart = RestartPolicy {
        max_restarts: 2,
        initial_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(100),
    };
    assert_eq!(restart.delay(0), Duration::from_millis(50));
    assert_eq!(restart.delay(10), Duration::from_millis(100));
    let supervisor = Supervisor::start(plan, restart, Arc::new(rtk_env::SystemClock)).unwrap();
    assert_eq!(
        supervisor.require_peers().unwrap_err().outcome(),
        Outcome::TargetUnavailable
    );
    let mut custodian = supervisor.role(ProcessRole::Custodian).unwrap();
    let mut broker = supervisor.role(ProcessRole::Broker).unwrap();
    let initial = custodian.wait_running().await.unwrap();
    broker.wait_running().await.unwrap();
    supervisor.require_peers().unwrap();
    let identity = custodian.call(b"identity".to_vec()).await.unwrap();
    let first_pid = std::str::from_utf8(&identity)
        .unwrap()
        .split(':')
        .next()
        .unwrap()
        .parse::<u32>()
        .unwrap();
    assert_ne!(first_pid, std::process::id());
    assert!(
        std::str::from_utf8(&identity)
            .unwrap()
            .ends_with(":custodian")
    );
    assert_ne!(identity, broker.call(b"identity".to_vec()).await.unwrap());
    assert_eq!(
        custodian.call(b"application-frame".to_vec()).await.unwrap(),
        b"application-frame"
    );
    for incarnation in 1..=2 {
        assert!(custodian.call(b"crash".to_vec()).await.is_err());
        assert_eq!(
            supervisor.require_peers().unwrap_err().outcome(),
            Outcome::TargetUnavailable
        );
        let restarted = custodian.wait_running().await.unwrap();
        assert!(matches!(restarted,RoleState::Running {incarnation:n,..} if n==incarnation));
        assert_ne!(initial, restarted);
        assert_eq!(
            custodian.call(b"re-authenticated".to_vec()).await.unwrap(),
            b"re-authenticated"
        );
    }
    assert!(custodian.call(b"crash".to_vec()).await.is_err());
    assert_eq!(
        custodian.wait_running().await.unwrap_err().outcome(),
        Outcome::TargetUnavailable
    );
    assert!(supervisor.require_peers().is_err());
    let broker_pid = match broker.state() {
        RoleState::Running { pid, .. } => pid,
        s => panic!("expected running broker: {s:?}"),
    };
    supervisor.shutdown().await.unwrap();
    assert!(matches!(broker.state(), RoleState::Stopped));
    #[cfg(target_os = "linux")]
    assert!(
        !std::path::Path::new(&format!("/proc/{broker_pid}")).exists(),
        "shutdown returns only after reaping child"
    );
    assert!(broker.call(b"after-shutdown".to_vec()).await.is_err());
}

#[cfg(target_os = "linux")]
fn kernel_confinement() {
    use std::os::{fd::AsRawFd, unix::net::UnixStream};
    let launcher = SandboxLauncher::new(std::env::current_exe().unwrap());
    let host = probe_host(&launcher).expect("actual syscall probes");
    println!("host probe: {}", serde_json::to_string(&host).unwrap());
    let ordinary = classify(&host, ClassContext::default());
    assert_eq!(ordinary.sc.class, CustodianClass::Sc3);
    assert_eq!(ordinary.x.class, EnforcementClass::X1);
    assert_eq!(ordinary.delegate.class, DelegateClass::D2);
    assert_eq!(
        ordinary.require_s2().unwrap_err().outcome(),
        Outcome::UnsupportedForRecipient
    );
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("custodian-key-marker");
    std::fs::write(&marker, b"private-marker").unwrap();
    let inherited = std::fs::File::open(&marker).unwrap();
    nix::fcntl::fcntl(
        &inherited,
        nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
    )
    .unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let mut request = SandboxRequest::new(std::env::current_exe().unwrap());
    request.args = vec![
        "agent".into(),
        marker.to_string_lossy().into(),
        inherited.as_raw_fd().to_string(),
    ];
    request.workspace = Some(workspace.path().to_owned());
    let (mut gate, inside) = UnixStream::pair().unwrap();
    gate.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let launch = launcher.launch(request, inside);
    if !host.sandbox.complete_construction {
        let error = match launch {
            Err(e) => e,
            Ok(_) => panic!("probe/launch disagreement"),
        };
        assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
        assert!(ordinary.x2_unavailable.is_some());
        println!(
            "X2 unavailable, explicitly asserted: {}",
            host.sandbox
                .failed_layer
                .as_deref()
                .unwrap_or("construction")
        );
        return;
    }
    let mut child =
        launch.unwrap_or_else(|e| panic!("complete probe passed but launch failed: {e}"));
    let report = classify(
        &host,
        ClassContext {
            agent: AgentPlacement::Confined(child.evidence().unwrap()),
            ..Default::default()
        },
    );
    assert_eq!(report.x.class, EnforcementClass::X2);
    assert_eq!(report.delegate.class, DelegateClass::D1);
    assert_eq!(
        report.sc.class,
        if host.container_detected {
            CustodianClass::Sc3
        } else {
            CustodianClass::Sc2
        }
    );
    let mut data = [0; 2];
    gate.read_exact(&mut data).unwrap();
    assert_eq!(data, *b"OK");
    assert_eq!(
        std::fs::read(workspace.path().join("result")).unwrap(),
        b"workspace write"
    );
    gate.write_all(b"q").unwrap();
    assert!(child.wait().unwrap().success());
    assert!(child.evidence().is_err());
    // A setup failure never starts the target. Missing binaries are a definite I/O error before
    // any sandbox is claimed, while unavailable kernel layers use capability-absent.
    let (unused, gate) = UnixStream::pair().unwrap();
    assert!(
        launcher
            .launch(SandboxRequest::new("/no/such/executable"), gate)
            .is_err()
    );
    drop(unused);
    // Exercise drop/termination while PID 1 is waiting: parent reaps the keeper only after it has
    // reaped PID 1, whose exit destroys the whole namespace.
    let (mut gate, inside) = UnixStream::pair().unwrap();
    gate.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut request = SandboxRequest::new(std::env::current_exe().unwrap());
    request.args = vec![
        "agent".into(),
        marker.to_string_lossy().into(),
        inherited.as_raw_fd().to_string(),
    ];
    request.workspace = Some(workspace.path().to_owned());
    let mut child = launcher.launch(request, inside).unwrap();
    gate.read_exact(&mut data).unwrap();
    let pid = child.id();
    child.terminate().unwrap();
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    println!(
        "active confined report: {}",
        serde_json::to_string(&report).unwrap()
    );
}
#[cfg(target_os = "linux")]
fn agent(args: &[String]) {
    use nix::{
        sys::{
            ptrace,
            uio::{RemoteIoVec, process_vm_readv},
        },
        unistd::Pid,
    };
    use std::io::IoSliceMut;
    assert_eq!(std::process::id(), 1, "target must be PID 1");
    assert!(
        !std::path::Path::new(&args[0]).exists(),
        "custodian path must be absent from mount view"
    );
    assert!(
        !std::path::Path::new("/.old").exists(),
        "old host root must be detached"
    );
    assert!(std::fs::write("/usr/rtkd-forbidden-test", b"x").is_err());
    assert!(
        std::fs::write("/proc/1/oom_score_adj", b"1").is_err(),
        "Landlock denies proc writes"
    );
    assert!(
        std::net::TcpStream::connect("127.0.0.1:80").is_err(),
        "network must go through inherited gate"
    );
    assert_eq!(ptrace::traceme(), Err(nix::errno::Errno::EPERM));
    let mut bytes = [0u8; 1];
    let mut local = [IoSliceMut::new(&mut bytes)];
    assert_eq!(
        process_vm_readv(
            Pid::from_raw(1),
            &mut local,
            &[RemoteIoVec { base: 0, len: 1 }]
        ),
        Err(nix::errno::Errno::EPERM)
    );
    assert_eq!(
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER),
        Err(nix::errno::Errno::EPERM)
    );
    let route = std::fs::read_to_string("/proc/net/route").unwrap();
    assert_eq!(route.lines().count(), 1, "no default route or veth");
    for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
        let link = std::fs::read_link(entry.unwrap().path()).unwrap();
        assert!(
            !link.to_string_lossy().contains("custodian-key-marker"),
            "inherited file bypass"
        );
    }
    std::fs::write("/tmp/scratch", b"temporary").unwrap();
    std::fs::write("/workspace/result", b"workspace write").unwrap();
    std::io::stdout().write_all(b"OK").unwrap();
    std::io::stdout().flush().unwrap();
    let mut command = [0];
    std::io::stdin().read_exact(&mut command).unwrap();
}
