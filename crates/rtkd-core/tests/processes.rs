//! Real binary entry, re-exec, kernel and IPC paths. Expectations come from PRD §17.5/§12.6.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
use rtk_types::{CustodianClass, DelegateClass, EnforcementClass};
use rtk_types::{HasOutcome, Outcome};
#[cfg(unix)]
use rtkd_core::{Result, process::ProcessRole, supervisor::*};
use rtkd_core::{platform::*, sandbox::*};
#[cfg(unix)]
use std::{
    io::{Read, Write},
    sync::Arc,
    time::Duration,
};
#[cfg(target_os = "linux")]
#[path = "support/installation.rs"]
mod installation;
#[cfg(target_os = "linux")]
#[path = "support/service_identity.rs"]
mod service_identity;

fn main() {
    #[cfg(target_os = "linux")]
    if std::env::args_os()
        .next()
        .is_some_and(|a| a.to_string_lossy().ends_with("stall-setup"))
    {
        std::thread::sleep(Duration::from_secs(30));
        return;
    }
    match reexec_entry() {
        Ok(Some(code)) => std::process::exit(code),
        Ok(None) => {}
        Err(e) => panic!("reexec: {e}"),
    }
    #[cfg(unix)]
    let args: Vec<_> = std::env::args().skip(1).collect();
    #[cfg(target_os = "linux")]
    if service_identity::dispatch(&args) {
        return;
    }
    #[cfg(target_os = "linux")]
    if installation::dispatch(&args) {
        return;
    }
    #[cfg(target_os = "linux")]
    if args.first().is_some_and(|a| a == "nodev-fixture") {
        nodev_fixture(std::path::Path::new(&args[1]));
        return;
    }
    #[cfg(target_os = "linux")]
    if args.first().is_some_and(|a| a == "agent-noexec") {
        let error = std::process::Command::new("/tools/cat")
            .arg("/dev/null")
            .status()
            .expect_err("a noexec tool ran");
        assert_eq!(error.raw_os_error(), Some(nix::libc::EACCES));
        return;
    }
    #[cfg(target_os = "linux")]
    if args.first().is_some_and(|a| a == "sandbox-parent") {
        let gate = std::os::unix::net::UnixStream::connect(&args[1]).unwrap();
        let launcher = SandboxLauncher::new(std::env::current_exe().unwrap());
        let mut child =
            std::thread::spawn(move || launcher.launch(SandboxRequest::new("/usr/bin/cat"), gate))
                .join()
                .unwrap()
                .unwrap();
        child.evidence().unwrap();
        println!("{}", child.id());
        std::io::stdout().flush().unwrap();
        let mut stop = [0];
        let _ = std::io::stdin().read_exact(&mut stop);
        return;
    }
    #[cfg(target_os = "linux")]
    if args.first().is_some_and(|a| a == "agent") {
        agent(&args[1..]);
        return;
    }
    #[cfg(target_os = "linux")]
    if args.first().is_some_and(|a| a == "agent-cores") {
        agent_cores(&args[1..]);
        return;
    }
    #[cfg(target_os = "linux")]
    if let Some(layer) = args.first().and_then(|a| a.strip_prefix("deny-")) {
        denied_layer(layer);
        return;
    }
    #[cfg(unix)]
    if args.first().is_some_and(|a| a == "verifier") {
        wrong_token_child();
        return;
    }
    #[cfg(unix)]
    if args.first().is_some_and(|a| a == "authority") {
        impostor_parent();
        return;
    }
    #[cfg(unix)]
    if args.first().is_some_and(|a| a == "impostor") {
        let bootstrap = read_child_bootstrap(ProcessRole::Authority).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(runtime.block_on(run_child(bootstrap, child_body)).is_err());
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
    {
        kernel_confinement();
        e_cells_stay_off_l_cell_cores();
        service_identity::run();
        installation::run();
        setup_failures_keep_their_outcomes();
        for layer in ["user", "landlock", "seccomp"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg(format!("deny-{layer}"))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{layer} fail-closed child: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let host = probe_host(&SandboxLauncher::new(std::env::current_exe().unwrap())).unwrap();
        assert!(!host.sandbox.complete_construction);
        assert_eq!(
            classify(&host, ClassContext::default())
                .require_x2()
                .unwrap_err()
                .outcome(),
            Outcome::CapabilityAbsent
        );
        println!("native sandbox unavailable: capability-absent asserted");
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(30), async {
                supervisor_lifecycle().await;
                supervisor_recovers_its_budget_after_a_stable_incarnation().await;
                supervisor_deadlines_and_start_failures_are_visible().await;
                rejected_children_never_become_ready().await;
                bounded_calls_and_shutdown().await;
            })
            .await
            .expect("bounded process test");
        });
    }
    println!("processes: supported runtime paths and unsupported-construction refusals passed");
}

#[cfg(unix)]
async fn child_body(mut context: RoleContext) -> Result<()> {
    assert!(
        std::env::var_os("HOME").is_none(),
        "parent environment must not cross role boundary"
    );
    if context.role == ProcessRole::Witness {
        return Ok(());
    }
    if context.role == ProcessRole::ExtHost {
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let key_store = tempfile::tempdir()?;
    assert_eq!(
        ServiceSeparation::observe(&context.channel, key_store.path(), "rtk-custodian-endpoint")
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent,
        "same-user process is never system SC-2"
    );
    #[cfg(target_os = "linux")]
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let target = std::fs::read_link(entry?.path())?;
        assert!(
            !target.to_string_lossy().contains("role-key-marker"),
            "role inherited an endpoint key descriptor"
        );
    }
    assert!(
        context.tokens.is_active(context.channel.token_id()),
        "WASM-compatible role registry must authenticate its own stream"
    );
    context.ready()?;
    let rendezvous = Arc::new(tokio::sync::Barrier::new(4));
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release = Arc::new(tokio::sync::Notify::new());
    let issuer = Arc::new(tokio::sync::Notify::new());
    let mut workers = tokio::task::JoinSet::new();
    for mut stream in context.platforms {
        let issuer = issuer.clone();
        let release = release.clone();
        let done = done.clone();
        let barrier = rendezvous.clone();
        workers.spawn(async move {
            while let Ok(frame) = stream.recv().await {
                if frame == b"end" {
                    issuer.notify_one();
                }
                if frame == b"outside" {
                    release.notified().await;
                }
                if frame.starts_with(b"hold") {
                    barrier.wait().await;
                }
                if frame == b"hold-a" {
                    done.store(true, std::sync::atomic::Ordering::Release);
                }
                if frame == b"after-a" && !done.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                if stream.send(&frame).await.is_err() {
                    break;
                }
            }
        });
    }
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
            b"issuer" => {
                issuer.notified().await;
                context.channel.send(b"issued").await?;
            }
            b"cancel" => {
                release.notify_one();
                context.channel.send(b"cancelled").await?;
            }
            b"slow" => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                context.channel.send(b"completed").await?;
            }
            b"hung" => std::thread::park(),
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
    #[cfg(target_os = "linux")]
    let (_key_directory, _key_file) = {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("role-key-marker");
        std::fs::write(&path, b"private-marker").unwrap();
        let file = std::fs::File::open(path).unwrap();
        nix::fcntl::fcntl(
            &file,
            nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty()),
        )
        .unwrap();
        (directory, file)
    };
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
        ..Default::default()
    };
    assert_eq!(restart.delay(0), Duration::from_millis(50));
    assert_eq!(restart.delay(10), Duration::from_millis(100));
    let supervisor = Supervisor::start(plan, restart, Arc::new(rtk_env::SystemClock)).unwrap();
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
    // Four different targets must reach the same child before any can reply. A
    // second frame for the first target cannot pass it while it waits there.
    let mut pending = futures::stream::FuturesUnordered::new();
    use futures::StreamExt;
    for (id, frame) in [
        (1, "hold-a"),
        (1, "after-a"),
        (2, "hold-b"),
        (3, "hold-c"),
        (4, "hold-d"),
    ] {
        let mut reply = Box::pin(custodian.platform_call([id; 32], frame.as_bytes().to_vec()));
        if id != 4 {
            assert!(futures::poll!(&mut reply).is_pending());
        }
        pending.push(reply);
    }
    let mut seen = Vec::new();
    while let Some(answer) = pending.next().await {
        let answer = answer.unwrap();
        seen.push(answer);
    }
    seen.sort();
    assert_eq!(
        seen,
        [
            b"after-a".to_vec(),
            b"hold-a".to_vec(),
            b"hold-b".to_vec(),
            b"hold-c".to_vec(),
            b"hold-d".to_vec()
        ]
    );
    drop(pending);
    for incarnation in 1..=2 {
        assert_eq!(
            custodian
                .call(b"crash".to_vec())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::OutcomeUnknown { reason: None }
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
        Outcome::OutcomeUnknown { reason: None }
    );
    assert!(supervisor.require_peers().is_err());
    #[cfg(target_os = "linux")]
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

#[cfg(unix)]
async fn supervisor_recovers_its_budget_after_a_stable_incarnation() {
    let clock = Arc::new(rtk_env::ManualClock::default());
    let supervisor = Supervisor::start(
        SupervisorPlan::user(std::env::current_exe().unwrap()),
        RestartPolicy {
            max_restarts: 1,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            ..Default::default()
        },
        clock.clone(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    for generation in 1..=3 {
        // Only the injected clock establishes stable uptime; no scheduling delay resets it.
        if generation > 1 {
            clock.advance(rtk_types::DurationMs::from_millis(50));
        }
        assert_eq!(
            role.call(b"crash".to_vec()).await.unwrap_err().outcome(),
            Outcome::OutcomeUnknown { reason: None }
        );
        assert!(
            matches!(role.wait_running().await.unwrap(), RoleState::Running { incarnation, .. } if incarnation == generation)
        );
    }
    assert!(role.call(b"crash".to_vec()).await.is_err());
    assert_eq!(
        role.wait_running().await.unwrap_err().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    supervisor.shutdown().await.unwrap();

    // A duration below the clock's millisecond resolution must not round down to zero uptime
    // and give a rapidly crashing role an unlimited restart budget.
    let supervisor = Supervisor::start(
        SupervisorPlan::user(std::env::current_exe().unwrap()),
        RestartPolicy {
            max_restarts: 1,
            initial_backoff: Duration::from_micros(1),
            max_backoff: Duration::from_micros(500),
            ..Default::default()
        },
        Arc::new(rtk_env::ManualClock::default()),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    assert!(role.call(b"crash".to_vec()).await.is_err());
    role.wait_running().await.unwrap();
    assert!(role.call(b"crash".to_vec()).await.is_err());
    assert_eq!(
        role.wait_running().await.unwrap_err().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    supervisor.shutdown().await.unwrap();
}

#[cfg(unix)]
async fn supervisor_deadlines_and_start_failures_are_visible() {
    let plan = SupervisorPlan {
        executable: std::env::current_exe().unwrap(),
        children: vec![ChildSpec {
            role: ProcessRole::ExtHost,
            required: true,
        }],
    };
    for (start_timeout, expected) in [
        (Duration::from_millis(20), Some(Outcome::TimedOut)),
        (Duration::from_secs(2), None),
    ] {
        let supervisor = Supervisor::start(
            plan.clone(),
            RestartPolicy {
                max_restarts: 0,
                start_timeout,
                call_timeout: Duration::from_secs(2),
                ..Default::default()
            },
            Arc::new(rtk_env::SystemClock),
        )
        .unwrap();
        let mut role = supervisor.role(ProcessRole::ExtHost).unwrap();
        if let Some(outcome) = expected {
            assert_eq!(role.wait_running().await.unwrap_err().outcome(), outcome);
            assert_eq!(role.state(), RoleState::Failed(outcome));
        } else {
            role.wait_running().await.unwrap();
            assert_eq!(role.call(b"slow".to_vec()).await.unwrap(), b"completed");
        }
        supervisor.shutdown().await.unwrap();
    }
    let supervisor = Supervisor::start(
        SupervisorPlan::user(std::env::current_exe().unwrap()),
        RestartPolicy {
            max_restarts: 0,
            call_timeout: Duration::from_millis(250),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    let running = role.wait_running().await.unwrap();
    let unknown = Outcome::OutcomeUnknown { reason: None };
    assert_eq!(
        role.platform_call([1; 32], b"outside".to_vec())
            .await
            .unwrap_err()
            .outcome(),
        unknown
    );
    // Even after the caller's deadline the external service has not
    // answered. Another destination and the control channel still work.
    assert_eq!(
        role.platform_call([2; 32], b"other".to_vec())
            .await
            .unwrap(),
        b"other"
    );
    // Eight more such services leave places for others.
    let mut slow = Vec::new();
    for key in 10..18 {
        let mut call = Box::pin(role.platform_call([key; 32], b"outside".to_vec()));
        assert!(futures::poll!(&mut call).is_pending());
        slow.push(call);
    }
    assert_eq!(
        role.platform_call([4; 32], b"beside".to_vec())
            .await
            .unwrap(),
        b"beside"
    );
    for call in slow {
        assert_eq!(call.await.unwrap_err().outcome(), unknown);
    }
    let mut queued = Box::pin(role.platform_call([1; 32], b"queued".to_vec()));
    assert!(futures::poll!(&mut queued).is_pending());
    for _ in 0..8 {
        let overload = tokio::time::timeout(
            Duration::from_millis(150),
            role.platform_call([1; 32], b"extra".to_vec()),
        )
        .await
        .expect("a slow key filled the queue");
        assert_eq!(overload.unwrap_err().outcome(), Outcome::Overloaded);
    }
    assert_eq!(
        role.platform_call([3; 32], b"fast".to_vec()).await.unwrap(),
        b"fast"
    );
    let mut issuing = Box::pin(role.call(b"issuer".to_vec()));
    assert!(futures::poll!(&mut issuing).is_pending());
    assert_eq!(role.end_call(b"end".to_vec()).await.unwrap(), b"end");
    assert_eq!(issuing.await.unwrap(), b"issued");
    // It waited behind a call that was never answered, and was not sent itself.
    assert_eq!(queued.await.unwrap_err().outcome(), Outcome::Overloaded);
    assert_eq!(role.call(b"cancel".to_vec()).await.unwrap(), b"cancelled");
    loop {
        match role.platform_call([1; 32], b"next".to_vec()).await {
            Err(error) if error.outcome() == Outcome::Overloaded => tokio::task::yield_now().await,
            result => {
                assert_eq!(result.unwrap(), b"next");
                break;
            }
        }
    }
    assert_eq!(role.state(), running);

    // A child that never answers is still reaped.
    assert_eq!(
        role.call(b"hung".to_vec()).await.unwrap_err().outcome(),
        unknown
    );
    while role.state() == running {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        role.wait_running().await.unwrap_err().outcome(),
        Outcome::TimedOut
    );
    supervisor.shutdown().await.unwrap();

    let missing = tempfile::tempdir().unwrap();
    let supervisor = Supervisor::start(
        SupervisorPlan::user(missing.path().join("missing-executable")),
        RestartPolicy {
            max_restarts: 0,
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    assert_eq!(
        role.wait_running().await.unwrap_err().outcome(),
        Outcome::Failed
    );
    assert_eq!(role.state(), RoleState::Failed(Outcome::Failed));
    supervisor.shutdown().await.unwrap();
    for policy in [
        RestartPolicy {
            start_timeout: Duration::ZERO,
            ..Default::default()
        },
        RestartPolicy {
            call_timeout: Duration::MAX,
            ..Default::default()
        },
    ] {
        assert!(Supervisor::start(plan.clone(), policy, Arc::new(rtk_env::SystemClock)).is_err());
    }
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
        std::fs::read_link("/proc/self/ns/ipc")
            .unwrap()
            .to_string_lossy()
            .into_owned(),
    ];
    request.workspace = Some(workspace.path().to_owned());
    request.tools = [("helper".into(), "/usr/bin/true".into())].into();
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
    assert_eq!(child.evidence().unwrap_err().outcome(), Outcome::Failed);
    // The private root itself lies below this workspace.
    let mut request = SandboxRequest::new("/usr/bin/true");
    request.workspace = Some(std::env::temp_dir());
    let (_gate, inside) = UnixStream::pair().unwrap();
    let mut child = launcher
        .launch(request, inside)
        .expect("temporary directory workspace");
    assert!(child.wait().unwrap().success());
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
        std::fs::read_link("/proc/self/ns/ipc")
            .unwrap()
            .to_string_lossy()
            .into_owned(),
    ];
    request.workspace = Some(workspace.path().to_owned());
    request.tools = [("helper".into(), "/usr/bin/true".into())].into();
    let mut child = launcher.launch(request, inside).unwrap();
    gate.read_exact(&mut data).unwrap();
    let pid = child.id();
    child.terminate().unwrap();
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    a_program_gets_all_of_its_input(&launcher, "/usr/bin/cat".into());
    // The parent owns the empty mountpoint. The fixture's mounts die with the child.
    let mountpoint = tempfile::tempdir().unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("nodev-fixture")
        .arg(mountpoint.path())
        .status()
        .unwrap();
    assert!(status.success(), "nodev fixture: {status}");
    sandbox_lifetime_follows_the_process(&launcher);
    println!(
        "active confined report: {}",
        serde_json::to_string(&report).unwrap()
    );
}
/// Exercise the same file with and without noexec, independently of the host's /dev/shm.
#[cfg(target_os = "linux")]
fn nodev_fixture(directory: &std::path::Path) {
    use nix::{
        mount::{MsFlags, mount},
        sched::{CloneFlags, unshare},
        sys::statvfs::{FsFlags, statvfs},
        unistd::{getgid, getuid},
    };
    let (uid, gid) = (getuid().as_raw(), getgid().as_raw());
    unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS)
        .expect("nodev fixture needs private user and mount namespaces");
    std::fs::write("/proc/self/setgroups", "deny").unwrap();
    std::fs::write("/proc/self/uid_map", format!("0 {uid} 1\n")).unwrap();
    std::fs::write("/proc/self/gid_map", format!("0 {gid} 1\n")).unwrap();
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .expect("nodev fixture needs private mount propagation");
    let flags = MsFlags::MS_NODEV | MsFlags::MS_NOSUID;
    mount(
        Some("tmpfs"),
        directory,
        Some("tmpfs"),
        flags,
        Some("mode=0700,size=8m"),
    )
    .expect("nodev fixture needs a writable executable tmpfs");
    let source = statvfs(directory).unwrap().flags();
    assert!(
        source.contains(FsFlags::ST_NODEV)
            && !source.intersects(FsFlags::ST_RDONLY | FsFlags::ST_NOEXEC),
        "unavailable nodev fixture: {source:?}"
    );
    let program = directory.join("cat");
    std::fs::copy("/usr/bin/cat", &program).unwrap();
    let executable = std::env::current_exe().unwrap();
    let launcher = SandboxLauncher::new(&executable);
    a_program_gets_all_of_its_input(&launcher, program.clone());

    // Setup must still succeed. Check the actual exec error inside the sandbox.
    mount(
        None::<&str>,
        directory,
        None::<&str>,
        flags | MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .expect("nodev fixture needs a noexec remount");
    assert!(
        statvfs(directory)
            .unwrap()
            .flags()
            .contains(FsFlags::ST_NOEXEC)
    );
    let mut request = SandboxRequest::new(executable);
    request.args = vec!["agent-noexec".into()];
    request.tools = [("cat".into(), program)].into();
    let (_gate, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut child = launcher.launch(request, inside).unwrap();
    assert!(child.wait().unwrap().success(), "noexec was not preserved");
}
/// What follows the bootstrap belongs to the program, even where both arrive at once.
#[cfg(target_os = "linux")]
fn a_program_gets_all_of_its_input(launcher: &SandboxLauncher, program: std::path::PathBuf) {
    let (mut gate, inside) = std::os::unix::net::UnixStream::pair().unwrap();
    gate.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let mut child = launcher
        .launch_proxy(SandboxRequest::new(program), inside)
        .unwrap();
    // The descriptor of its loopback listener travels with one byte, which is all there is here.
    gate.read_exact(&mut [0]).unwrap();
    let mut sent = Vec::new();
    ToolBootstrap {
        environment: Default::default(),
        files: Default::default(),
        input: None,
    }
    .send(&mut sent)
    .unwrap();
    let input: Vec<u8> = (0..20_000u32).flat_map(|n| n.to_be_bytes()).collect();
    sent.extend_from_slice(&input);
    let mut writer = gate.try_clone().unwrap();
    let writing = std::thread::spawn(move || {
        writer.write_all(&sent).unwrap();
        writer.shutdown(std::net::Shutdown::Write).unwrap();
    });
    let mut echoed = Vec::new();
    gate.read_to_end(&mut echoed).unwrap();
    writing.join().unwrap();
    assert!(echoed == input, "{} of {} bytes", echoed.len(), input.len());
    assert!(child.wait().unwrap().success());
}
#[cfg(target_os = "linux")]
fn sandbox_lifetime_follows_the_process(launcher: &SandboxLauncher) {
    use std::{
        io::BufRead,
        os::unix::net::{UnixListener, UnixStream},
        process::{Command, Stdio},
    };
    let (mut gate, inside) = UnixStream::pair().unwrap();
    gate.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let launcher = launcher.clone();
    let mut child =
        std::thread::spawn(move || launcher.launch(SandboxRequest::new("/usr/bin/cat"), inside))
            .join()
            .unwrap()
            .unwrap();
    // join proves the launching thread has exited; a live echo proves the agent survived it.
    gate.write_all(b"alive").unwrap();
    let mut echoed = [0; 5];
    gate.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"alive");
    child.evidence().unwrap();
    child.terminate().unwrap();

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("gate");
    let listener = UnixListener::bind(&path).unwrap();
    // Adopt and reap the keeper after killing its supervisor, leaving no orphan test process.
    nix::sys::prctl::set_child_subreaper(true).unwrap();
    let mut parent = Command::new(std::env::current_exe().unwrap())
        .arg("sandbox-parent")
        .arg(&path)
        .env("TMPDIR", directory.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut gate, _) = listener.accept().unwrap();
    gate.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut ready = String::new();
    std::io::BufReader::new(parent.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let keeper = nix::unistd::Pid::from_raw(ready.trim().parse().unwrap());
    gate.write_all(b"alive").unwrap();
    gate.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"alive");
    parent.kill().unwrap();
    parent.wait().unwrap();
    assert_eq!(
        gate.read(&mut echoed).unwrap(),
        0,
        "parent death must close every namespace gate descriptor"
    );
    nix::sys::wait::waitpid(keeper, None).unwrap();
    nix::sys::prctl::set_child_subreaper(false).unwrap();
    assert!(!std::path::Path::new(&format!("/proc/{keeper}")).exists());
    assert!(
        std::fs::read_dir(directory.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("rtkd-cell-")
        }),
        "supervisor death must remove the host cell mountpoint"
    );
}

#[cfg(target_os = "linux")]
fn setup_failures_keep_their_outcomes() {
    let directory = tempfile::tempdir().unwrap();
    let stalled = directory.path().join("stall-setup");
    std::os::unix::fs::symlink(std::env::current_exe().unwrap(), &stalled).unwrap();
    assert_eq!(
        SandboxLauncher::new(stalled).probe().unwrap_err().outcome(),
        Outcome::TimedOut
    );
    assert_eq!(
        SandboxLauncher::new("/usr/bin/true")
            .probe()
            .unwrap_err()
            .outcome(),
        Outcome::Failed
    );
}
#[cfg(target_os = "linux")]
fn agent(args: &[String]) {
    use nix::{
        sys::{
            ptrace,
            uio::{RemoteIoVec, process_vm_readv, process_vm_writev},
        },
        unistd::Pid,
    };
    use std::io::{IoSlice, IoSliceMut};
    assert_eq!(std::process::id(), 1, "target must be PID 1");
    assert_ne!(
        std::fs::read_link("/proc/self/ns/ipc")
            .unwrap()
            .to_string_lossy(),
        args[2],
        "host IPC must not bypass the gate"
    );
    assert_eq!(
        nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_CORE).unwrap(),
        (0, 0)
    );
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
    // Loopback can host Part B's unchanged-tool proxy, but there is no host/external route.
    let local_proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_client = std::net::TcpStream::connect(local_proxy.local_addr().unwrap()).unwrap();
    let (_accepted, _) = local_proxy.accept().unwrap();
    drop(proxy_client);
    assert!(
        std::net::TcpStream::connect_timeout(
            &"192.0.2.1:443".parse().unwrap(),
            Duration::from_secs(1)
        )
        .is_err()
    );
    assert_eq!(
        std::os::unix::net::UnixStream::connect("/workspace/host.sock")
            .unwrap_err()
            .raw_os_error(),
        Some(nix::libc::EPERM),
        "new UNIX sockets must not bypass the inherited gate"
    );
    // A connected stream pair has no address; a datagram end could be aimed at a host path.
    let (mut one, mut other) = std::os::unix::net::UnixStream::pair().unwrap();
    one.write_all(b"x").unwrap();
    other.read_exact(&mut [0]).unwrap();
    assert_eq!(
        std::os::unix::net::UnixDatagram::pair()
            .unwrap_err()
            .raw_os_error(),
        Some(nix::libc::EPERM)
    );
    // The extra executables run from /tools and cannot be replaced there.
    assert!(
        std::process::Command::new("/tools/helper")
            .status()
            .unwrap()
            .success()
    );
    assert!(std::fs::write("/tools/helper", b"x").is_err());
    assert!(std::fs::write("/tools/other", b"x").is_err());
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
        process_vm_writev(
            Pid::from_raw(1),
            &[IoSlice::new(b"x")],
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

/// The CPUs this thread may run on.
#[cfg(target_os = "linux")]
fn allowed_cpus() -> Vec<usize> {
    let set = nix::sched::sched_getaffinity(nix::unistd::Pid::from_raw(0)).unwrap();
    (0..nix::sched::CpuSet::count())
        .filter(|cpu| set.is_set(*cpu).unwrap())
        .collect()
}

/// Inside an E cell: it runs on every allowed core but the excluded one, and cannot move onto it.
#[cfg(target_os = "linux")]
fn agent_cores(args: &[String]) {
    let excluded: usize = args[0].parse().unwrap();
    let expected: Vec<usize> = args[1].split(',').map(|cpu| cpu.parse().unwrap()).collect();
    assert_eq!(allowed_cpus(), expected, "the E cell's cores");
    let mut onto = nix::sched::CpuSet::new();
    onto.set(excluded).unwrap();
    assert_eq!(
        nix::sched::sched_setaffinity(nix::unistd::Pid::from_raw(0), &onto),
        Err(nix::errno::Errno::EPERM),
        "an E cell cannot move onto an L cell's core"
    );
    assert_eq!(allowed_cpus(), expected);
    std::io::stdout().write_all(b"OK").unwrap();
    std::io::stdout().flush().unwrap();
}

/// §7.11 T-CELL: "L cells run on cores not shared with E cells." The launcher starts an E cell
/// on every core it may use except the custodian's L-cell cores, and the cell cannot change
/// that; with no other core left, it starts nothing (`capability-absent`).
#[cfg(target_os = "linux")]
fn e_cells_stay_off_l_cell_cores() {
    use std::os::unix::net::UnixStream;
    let host = probe_host(&SandboxLauncher::new(std::env::current_exe().unwrap())).unwrap();
    if !host.sandbox.complete_construction {
        println!("X2 unavailable: no E cell to place");
        return;
    }
    let cpus = allowed_cpus();
    assert!(
        cpus.len() >= 2,
        "a host with a core for E cells and one for L cells"
    );
    let l_core = *cpus.last().unwrap();
    let expected: Vec<String> = cpus[..cpus.len() - 1]
        .iter()
        .map(ToString::to_string)
        .collect();
    let launcher =
        SandboxLauncher::new(std::env::current_exe().unwrap()).excluding_cores(vec![l_core]);
    let mut request = SandboxRequest::new(std::env::current_exe().unwrap());
    request.args = vec!["agent-cores".into(), l_core.to_string(), expected.join(",")];
    let (mut gate, inside) = UnixStream::pair().unwrap();
    gate.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut child = launcher.launch(request, inside).unwrap();
    let exited = child.wait().unwrap();
    let mut answer = Vec::new();
    gate.read_to_end(&mut answer).unwrap();
    assert_eq!(String::from_utf8_lossy(&answer), "OK");
    assert!(exited.success());
    let (_gate, inside) = UnixStream::pair().unwrap();
    let refused = match SandboxLauncher::new(std::env::current_exe().unwrap())
        .excluding_cores(cpus)
        .launch(SandboxRequest::new("/usr/bin/true"), inside)
    {
        Err(error) => error,
        Ok(_) => panic!("an E cell started with no core outside the L cells'"),
    };
    assert_eq!(refused.outcome(), Outcome::CapabilityAbsent);
}

#[cfg(target_os = "linux")]
fn denied_layer(layer: &str) {
    use seccompiler::{SeccompAction, SeccompFilter};
    let syscall = match layer {
        "user" => nix::libc::SYS_unshare,
        "landlock" => nix::libc::SYS_landlock_restrict_self,
        "seccomp" => nix::libc::SYS_seccomp,
        _ => panic!("unknown test layer"),
    };
    let filter = SeccompFilter::new(
        [(syscall, vec![])].into_iter().collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(nix::libc::EPERM as u32),
        std::env::consts::ARCH.try_into().unwrap(),
    )
    .unwrap();
    let program: seccompiler::BpfProgram = filter.try_into().unwrap();
    seccompiler::apply_filter(&program).unwrap();
    let launcher = SandboxLauncher::new(std::env::current_exe().unwrap());
    let host = probe_host(&launcher).unwrap();
    assert!(
        !host.sandbox.complete_construction,
        "a denied layer must never earn X2"
    );
    assert_eq!(host.sandbox.refusal, Some(Outcome::CapabilityAbsent));
    let (_outside, gate) = std::os::unix::net::UnixStream::pair().unwrap();
    let error = match launcher.launch(SandboxRequest::new("/usr/bin/true"), gate) {
        Err(e) => e,
        Ok(_) => panic!("sandbox launched despite denied {layer}"),
    };
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    let report = classify(&host, ClassContext::default());
    assert_eq!(report.sc.class, CustodianClass::Sc3);
    assert_eq!(report.delegate.class, DelegateClass::D2);
    assert_eq!(
        report.require_x2().unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
}
#[cfg(unix)]
fn raw_bootstrap() -> zeroize::Zeroizing<Vec<u8>> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin().take(8192).read_to_end(&mut bytes).unwrap();
    assert!(bytes.len() >= 36);
    bytes
}
#[cfg(unix)]
fn wrong_token_child() {
    let bytes = raw_bootstrap();
    let metadata: serde_json::Value = serde_json::from_slice(&bytes[36..]).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let token = rtk_ipc::TokenRegistry::new()
            .mint(&mut rand_core::OsRng)
            .unwrap();
        let result = rtk_ipc::connect_unix_with_server_uid(
            metadata["socket"].as_str().unwrap(),
            &token,
            metadata["supervisor_uid"].as_u64().unwrap() as u32,
        )
        .await;
        assert!(matches!(result, Err(rtk_ipc::IpcError::TokenRejected)));
    });
}
#[cfg(unix)]
fn impostor_parent() {
    let bytes = raw_bootstrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("impostor")
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&bytes).unwrap();
    assert!(child.wait().unwrap().success());
}
#[cfg(unix)]
async fn rejected_children_never_become_ready() {
    // Wrong per-client token, a correct-token same-UID grandchild with the wrong kernel PID,
    // and an authenticated role that exits before readiness are all fail-closed.
    for role in [
        ProcessRole::Verifier,
        ProcessRole::Authority,
        ProcessRole::Witness,
    ] {
        let supervisor = Supervisor::start(
            SupervisorPlan {
                executable: std::env::current_exe().unwrap(),
                children: vec![ChildSpec {
                    role,
                    required: true,
                }],
            },
            RestartPolicy {
                max_restarts: 0,
                ..Default::default()
            },
            Arc::new(rtk_env::SystemClock),
        )
        .unwrap();
        let mut handle = supervisor.role(role).unwrap();
        let cause = handle.wait_running().await.unwrap_err().outcome();
        // Either the process exit or the truncated readiness frame can be observed first.
        assert!(
            matches!(cause, Outcome::TargetUnavailable | Outcome::Malformed),
            "{role:?}: {cause}"
        );
        assert_eq!(handle.state(), RoleState::Failed(cause));
        assert_eq!(
            supervisor.require_peers().unwrap_err().outcome(),
            Outcome::TargetUnavailable
        );
        assert!(handle.call(b"must not execute".to_vec()).await.is_err());
        supervisor.shutdown().await.unwrap();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
async fn bounded_calls_and_shutdown() {
    let supervisor = Supervisor::start(
        SupervisorPlan::user(std::env::current_exe().unwrap()),
        RestartPolicy::default(),
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    let mut handle = supervisor.role(ProcessRole::Custodian).unwrap();
    handle.wait_running().await.unwrap();
    let mut callers = tokio::task::JoinSet::new();
    // All admitted requests block until cancellation. A finite request queue must reject excess
    // work instead of admitting unlimited waiting callers; no timer establishes this ordering.
    for _ in 0..128 {
        let caller = handle.clone();
        callers.spawn(async move { caller.call(b"wait-for-stop".to_vec()).await });
    }
    let first = callers.join_next().await.unwrap().unwrap().unwrap_err();
    assert_eq!(first.outcome(), Outcome::Overloaded);
    supervisor.shutdown().await.unwrap();
    while let Some(result) = callers.join_next().await {
        assert!(result.unwrap().is_err());
    }
    assert!(matches!(handle.state(), RoleState::Stopped));
}
