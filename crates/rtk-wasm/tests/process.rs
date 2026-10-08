#![cfg(target_os = "linux")]
mod common;
use common::*;
use rtk_types::{Generation, HasOutcome, Outcome, RegistrationId};
use rtk_wasm::{ipc::*, *};
use std::{process::Stdio, sync::Arc};
use tokio::io::{AsyncBufReadExt, BufReader};

struct ProjectionGate(std::sync::atomic::AtomicU8);
impl HostGateway for ProjectionGate {
    fn http_outcome(
        &self,
        _: &EffectContext,
        _: &NetworkRequest,
        _: &rtk_net::HttpResponse,
    ) -> rtk_proto::OutcomeStatus {
        rtk_proto::OutcomeStatus::Unknown
    }
    fn begin<'a>(
        &'a self,
        c: &'a EffectContext,
        _: EffectRequest<'a>,
    ) -> HostFuture<'a, JournaledAttempt> {
        Box::pin(async move {
            let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            Ok(JournaledAttempt {
                record: rtk_proto::AttemptRecord {
                    attempt_id: rtk_types::AttemptId::from_bytes([n; 16]),
                    effect_id: rtk_types::EffectId::from_bytes([8; 32]),
                    request_id: c.scope.request,
                    claim_generation: Generation(1),
                    effect_class: c.class,
                    executor: rtk_types::DeviceId::from_bytes([8; 16]),
                    time: rtk_types::Timestamp::UNIX_EPOCH,
                    disclosure_ref: None,
                    args_commitment: rtk_proto::ArgsCommitment([8; 32]),
                },
                ext_key: rtk_proto::ExtKey([8; 32]),
            })
        })
    }
    fn finish<'a>(
        &'a self,
        _: &'a JournaledAttempt,
        _: rtk_proto::OutcomeStatus,
    ) -> HostFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
    fn use_secret<'a>(
        &'a self,
        _: &'a EffectContext,
        r: &'a SecretRequest,
        _: &'a JournaledAttempt,
    ) -> HostFuture<'a, zeroize::Zeroizing<Vec<u8>>> {
        Box::pin(async move {
            assert_eq!(r.handle, rtk_types::SecretHandleId::from_bytes([7; 16]));
            assert!(r.response_limit >= 9);
            if self.0.load(std::sync::atomic::Ordering::SeqCst) == 2 {
                std::fs::write("/ipc/blocked", b"ready").unwrap();
                let limit = std::time::Instant::now() + std::time::Duration::from_secs(3);
                while !std::path::Path::new("/ipc/release").exists()
                    && std::time::Instant::now() < limit
                {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
            Ok(zeroize::Zeroizing::new(b"handle:ok".to_vec()))
        })
    }
}

#[test]
fn isolated_child() {
    if std::env::var_os("RTK_WASM_TEST_CHILD").is_none() {
        return;
    }
    // bwrap supplies a new mount/PID/user/network namespace before this binary
    // starts. None of these host key/MLS paths exists inside the child namespace.
    for path in std::env::var("RTK_WASM_TEST_KEYS").unwrap().split(':') {
        assert!(std::fs::read(path).is_err());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let tokens = rtk_ipc::TokenRegistry::new();
        let _token = tokens
            .mint(&mut rtk_crypto::SeededRng::from_seed([9; 32]))
            .unwrap();
        let listener = rtk_ipc::UnixIpcListener::bind(
            "/ipc/host.sock",
            rtk_ipc::PeerAuthorization::new(nix::unistd::geteuid().as_raw(), tokens.clone()),
        )
        .await
        .unwrap();
        println!("\nREADY");
        use std::io::Write;
        std::io::stdout().flush().unwrap();
        let mut stream = None;
        for _ in 0..3 {
            if let Ok(s) = listener.accept().await.unwrap().authenticate().await {
                stream = Some(s);
                break;
            }
        }
        let stream = stream.expect("authenticated supervisor");
        assert_ne!(stream.peer_credentials().pid, Some(std::process::id()));
        let services = HostServices {
            gateway: Some(Arc::new(ProjectionGate(std::sync::atomic::AtomicU8::new(
                0,
            )))),
            async_runtime: Some(tokio::runtime::Handle::current()),
            ..HostServices::default()
        };
        run_host_loop(
            stream,
            tokens,
            Arc::new(WasmiHost::new()),
            signer().verifying_key(),
            services,
            true,
        )
        .await
        .unwrap();
    });
}
async fn exchange(stream: &mut rtk_ipc::AuthenticatedUnixStream, command: Command) -> Response {
    stream
        .send(&encode_command(&command).unwrap())
        .await
        .unwrap();
    decode_response(&stream.recv().await.unwrap()).unwrap()
}
async fn collect(
    stream: &mut rtk_ipc::AuthenticatedUnixStream,
    request: rtk_types::RequestId,
) -> Response {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match exchange(stream, Command::Collect { request }).await {
                Response::Pending(_) => tokio::task::yield_now().await,
                response => return response,
            }
        }
    })
    .await
    .unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_sandboxed_child_hosts_plaintext_network_extensions() {
    let tmp = tempfile::tempdir().unwrap();
    let socket_dir = tmp.path().join("ipc");
    std::fs::create_dir(&socket_dir).unwrap();
    let keys: [_; 3] =
        ["device-key", "custodian-key", "mls-state"].map(|name| tmp.path().join(name));
    for key in &keys {
        std::fs::write(key, b"test-only marker").unwrap();
    }
    let key_paths = keys
        .iter()
        .map(|p| p.to_str().unwrap())
        .collect::<Vec<_>>()
        .join(":");
    let exe = std::env::current_exe().unwrap();
    let mut child = tokio::process::Command::new("bwrap")
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-net",
            "--die-with-parent",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
        ])
        .arg(exe)
        .arg("/test-host")
        .arg("--bind")
        .arg(&socket_dir)
        .arg("/ipc")
        .args([
            "--setenv",
            "RTK_WASM_TEST_CHILD",
            "1",
            "--setenv",
            "RTK_WASM_TEST_KEYS",
        ])
        .arg(key_paths)
        .args([
            "/test-host",
            "--exact",
            "isolated_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let line = output
                .next_line()
                .await
                .unwrap()
                .expect("child must reach READY");
            if line.trim() == "READY" {
                break;
            }
        }
    })
    .await
    .unwrap();
    let tokens = rtk_ipc::TokenRegistry::new();
    let wrong = tokens
        .mint(&mut rtk_crypto::SeededRng::from_seed([8; 32]))
        .unwrap();
    assert!(
        rtk_ipc::connect_unix(socket_dir.join("host.sock"), &wrong)
            .await
            .is_err()
    );
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens
        .mint(&mut rtk_crypto::SeededRng::from_seed([9; 32]))
        .unwrap();
    let mut stream = rtk_ipc::connect_unix(socket_dir.join("host.sock"), &token)
        .await
        .unwrap();
    let caps = [
        Capability::Plaintext,
        Capability::Network {
            origin: "https://example.com".into(),
        },
    ];
    let m = manifest(caps.clone());
    let wasm = wat::parse_str(module(
        &["plaintext_len"],
        "i64.const 0 i64.const 0 i64.const 0 call $plaintext_len i32.wrap_i64",
    ))
    .unwrap();
    let pin = rtk_crypto::sha256(&wasm);
    let package = ExtensionPackage::sign(m, wasm, &signer()).unwrap();
    let declaration = match exchange(
        &mut stream,
        Command::Install {
            instance: RegistrationId::from_bytes([4; 16]),
            package,
            pin,
            budgets: Budgets::default(),
        },
    )
    .await
    {
        Response::Installed(d) => d,
        _ => panic!("install failed"),
    };
    let body = || InvocationInput::Endpoint {
        header: None,
        plaintext: zeroize::Zeroizing::new(b"private message".to_vec()),
    };
    assert!(matches!(
        exchange(
            &mut stream,
            Command::Invoke {
                scope: scope(),
                input: body()
            }
        )
        .await,
        Response::Refused(_)
    ));
    assert!(matches!(
        exchange(&mut stream, Command::Declare(declaration)).await,
        Response::Ok
    ));
    let (a, g) = grant_set(Generation(1), caps);
    for grant in g {
        assert!(matches!(
            exchange(
                &mut stream,
                Command::Grant {
                    authority: a.clone(),
                    grant
                }
            )
            .await,
            Response::Ok
        ));
    }
    assert!(matches!(
        exchange(
            &mut stream,
            Command::Invoke {
                scope: scope(),
                input: body()
            }
        )
        .await,
        Response::Started(_)
    ));
    match collect(&mut stream, scope().request).await {
        Response::Completed(reply) => assert_eq!(reply.value, 15),
        _ => panic!("invocation failed"),
    }

    let secret = SecretRequest {
        handle: rtk_types::SecretHandleId::from_bytes([7; 16]),
        use_name: "bound:example".into(),
        parameters: vec![],
        response_limit: 32,
    };
    let bytes = rtk_codec::to_vec(&secret).unwrap();
    let escaped = bytes
        .iter()
        .map(|b| format!("\\{b:02x}"))
        .collect::<String>();
    let text = format!(
        r#"(module
      (import "rtk" "secret_use" (func $use (param i64 i64 i64) (result i64)))
      (import "rtk" "buffer_read" (func $read (param i64 i64 i64) (result i64)))
      (import "rtk" "emit" (func $emit (param i64 i64 i64) (result i64)))
      (memory (export "memory") 1) (data (i32.const 0) "{escaped}") (func (export "health_check") (result i32) i32.const 0)
      (func (export "run") (result i32) i64.const 0 i64.const {} i64.const 0 call $use i64.const 4096 i64.const 32 call $read drop i64.const 4096 i64.const 9 i64.const 0 call $emit drop i32.const 0))"#,
        bytes.len()
    );
    let caps = [
        Capability::SecretUse {
            handle: secret.handle,
            use_name: secret.use_name.clone(),
        },
        Capability::Output,
    ];
    let wasm = wat::parse_str(text).unwrap();
    let pin = rtk_crypto::sha256(&wasm);
    let package = ExtensionPackage::sign(manifest(caps.clone()), wasm, &signer()).unwrap();
    let (a, g) = grant_set(Generation(2), caps);
    let declaration = Declaration {
        instance: RegistrationId::from_bytes([4; 16]),
        generation: Generation(2),
        module_hash: pin,
        plaintext_recipient: false,
        destinations: ["gate:bound:example".into()].into(),
    };
    assert!(matches!(
        exchange(
            &mut stream,
            Command::Swap {
                package,
                pin,
                grants: g.into_iter().map(|g| (a.clone(), g)).collect(),
                declaration: Some(declaration),
                quiesce: rtk_types::DurationMs::ZERO
            }
        )
        .await,
        Response::Swapped(_)
    ));
    assert!(matches!(
        exchange(
            &mut stream,
            Command::Invoke {
                scope: scope(),
                input: InvocationInput::Empty
            }
        )
        .await,
        Response::Started(_)
    ));
    match collect(&mut stream, scope().request).await {
        Response::Completed(reply) => assert_eq!(&*reply.output[0].bytes, b"handle:ok"),
        _ => panic!("gate invocation failed"),
    }
    let mut second = scope();
    second.request = rtk_types::RequestId::from_bytes([11; 16]);
    assert!(matches!(
        exchange(
            &mut stream,
            Command::Invoke {
                scope: second,
                input: InvocationInput::Empty
            }
        )
        .await,
        Response::Started(_)
    ));
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while !socket_dir.join("blocked").exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            exchange(
                &mut stream,
                Command::Collect {
                    request: rtk_types::RequestId::from_bytes([11; 16])
                }
            )
        )
        .await
        .unwrap(),
        Response::Pending(_)
    ));
    assert!(matches!(
        exchange(&mut stream, Command::Revoke(Capability::Output)).await,
        Response::Ok
    ));
    let mut shutdown = tokio::spawn(async move { exchange(&mut stream, Command::Shutdown).await });
    let premature = tokio::time::timeout(std::time::Duration::from_millis(40), &mut shutdown).await;
    std::fs::write(socket_dir.join("release"), b"release").unwrap();
    assert!(
        premature.is_err(),
        "Stopped must wait for the blocked invocation to terminate"
    );
    assert!(matches!(shutdown.await.unwrap(), Response::Stopped));
    let status = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_process_or_unavailable_sandbox_is_capability_absent() {
    let tmp = tempfile::tempdir().unwrap();
    let tokens = rtk_ipc::TokenRegistry::new();
    let token = tokens
        .mint(&mut rtk_crypto::SeededRng::from_seed([1; 32]))
        .unwrap();
    let listener = rtk_ipc::UnixIpcListener::bind(
        tmp.path().join("socket"),
        rtk_ipc::PeerAuthorization::new(nix::unistd::geteuid().as_raw(), tokens),
    )
    .await
    .unwrap();
    let path = tmp.path().join("socket");
    let client = tokio::spawn(async move { rtk_ipc::connect_unix(path, &token).await.unwrap() });
    let stream = listener
        .accept()
        .await
        .unwrap()
        .authenticate()
        .await
        .unwrap();
    let _client = client.await.unwrap();
    for sandbox in [false, true] {
        assert_eq!(
            IsolatedProcess::from_authenticated_supervisor(&stream, sandbox)
                .err()
                .unwrap()
                .outcome(),
            Outcome::CapabilityAbsent
        );
    }
}
proptest::proptest! {
    #[test]
    fn protocol_parsers_are_bounded(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..4096)) {let _=decode_command(&bytes);let _=decode_response(&bytes);}
}
