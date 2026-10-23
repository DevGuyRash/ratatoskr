#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod common;
use common::*;
use rtk_net::tls::{ClientTls, TlsIdentity, TrustRoots};
use rtk_net::{Destination, Dns, InternalDestination, Network, NetworkPolicy, Origin};
use rtk_proto::{ArgsCommitment, AttemptRecord, ExtKey, OutcomeStatus};
use rtk_types::{
    AttemptId, DeviceId, DurationMs, EffectClass, EffectId, Generation, HasOutcome, MeterAxis,
    Outcome, RegistrationId, Timestamp,
};
use rtk_wasm::*;
use std::{
    collections::VecDeque,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use zeroize::Zeroizing;

#[derive(Default)]
struct Journal {
    next: AtomicU64,
    started: Mutex<Vec<AttemptRecord>>,
    finished: Mutex<Vec<OutcomeStatus>>,
    deny: bool,
    fail_finish: bool,
    unproven: bool,
    block_classifier: Option<Arc<NativeBlock>>,
    block_begin: Option<Arc<BeginBlock>>,
}
struct NativeBlock {
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    released: Mutex<bool>,
    wake: std::sync::Condvar,
}
struct BeginBlock {
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: tokio::sync::Notify,
}

impl HostGateway for Journal {
    fn http_outcome(
        &self,
        _: &EffectContext,
        _: &NetworkRequest,
        response: &rtk_net::HttpResponse,
    ) -> OutcomeStatus {
        if let Some(block) = &self.block_classifier {
            if let Some(tx) = block.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let released = block.released.lock().unwrap();
            let _guard = block
                .wake
                .wait_timeout_while(released, std::time::Duration::from_secs(3), |released| {
                    !*released
                })
                .unwrap();
        }
        if !self.unproven && response.status.is_success() {
            OutcomeStatus::Done
        } else {
            OutcomeStatus::Unknown
        }
    }
    fn begin<'a>(
        &'a self,
        context: &'a EffectContext,
        _: EffectRequest<'a>,
    ) -> HostFuture<'a, JournaledAttempt> {
        Box::pin(async move {
            if self.deny {
                return Err(Error::Refused(Outcome::JournalUnavailable));
            }
            assert_eq!(context.class, EffectClass::E3);
            let n = self.next.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 256
                && let Some(block) = &self.block_begin
            {
                if let Some(tx) = block.entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                block.release.notified().await;
            }
            let mut id = [0; 16];
            id[..8].copy_from_slice(&n.to_le_bytes());
            let record = AttemptRecord {
                attempt_id: AttemptId::from_bytes(id),
                effect_id: EffectId::from_bytes([0; 32]),
                request_id: context.scope.request,
                claim_generation: Generation(1),
                effect_class: context.class,
                executor: DeviceId::from_bytes([5; 16]),
                time: Timestamp::UNIX_EPOCH,
                disclosure_ref: None,
                args_commitment: ArgsCommitment([0; 32]),
            };
            self.started.lock().unwrap().push(record.clone());
            Ok(JournaledAttempt {
                record,
                ext_key: ExtKey([0; 32]),
            })
        })
    }
    fn finish<'a>(&'a self, _: &'a JournaledAttempt, status: OutcomeStatus) -> HostFuture<'a, ()> {
        Box::pin(async move {
            if self.fail_finish {
                return Err(Error::Refused(Outcome::JournalUnavailable));
            }
            self.finished.lock().unwrap().push(status);
            Ok(())
        })
    }
    fn use_secret<'a>(
        &'a self,
        _: &'a EffectContext,
        _: &'a SecretRequest,
        _: &'a JournaledAttempt,
    ) -> HostFuture<'a, Zeroizing<Vec<u8>>> {
        Box::pin(async { Err(Error::Refused(Outcome::CapabilityAbsent)) })
    }
}
struct Answers {
    values: Mutex<VecDeque<Vec<IpAddr>>>,
    calls: AtomicUsize,
}
impl Dns for Answers {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<Vec<IpAddr>, rtk_net::Error>> + Send + 'a>>
    {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut a = self.values.lock().unwrap();
        let result = if a.len() > 1 {
            a.pop_front()
        } else {
            a.front().cloned()
        };
        Box::pin(async { Ok(result.unwrap()) })
    }
}
struct Tls {
    root: rustls::pki_types::CertificateDer<'static>,
    identity: TlsIdentity,
    clock: Arc<rtk_env::ManualClock>,
}
impl Tls {
    fn new() -> Self {
        let mut params = rcgen::CertificateParams::new(vec!["test root".into()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate().unwrap())
            .unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["sink.test".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2027, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca).unwrap();
        Self {
            root: ca.der().clone(),
            identity: TlsIdentity::from_pkcs8(
                vec![cert.der().clone()],
                Zeroizing::new(key.serialize_der()),
            )
            .unwrap(),
            clock: Arc::new(rtk_env::ManualClock::new(Timestamp::from_millis(
                1_791_000_000_000,
            ))),
        }
    }
    fn network(&self, origin: &str, dns: Arc<dyn Dns>, allow_internal: bool) -> Network {
        let d = Destination::parse(origin).unwrap();
        let mut policy = NetworkPolicy::default();
        policy.allowed_ports.insert((d.protocol(), d.port()));
        if allow_internal {
            policy.internal_destinations.push(InternalDestination {
                origin: Origin::parse(origin).unwrap(),
                addresses: ["127.0.0.1".parse().unwrap()].into(),
            });
        }
        Network::new(
            policy,
            dns,
            ClientTls::new(
                TrustRoots::Private(vec![self.root.clone()]),
                None,
                None,
                self.clock.clone(),
            )
            .unwrap(),
        )
    }
}
fn dns(values: Vec<Vec<IpAddr>>) -> Arc<Answers> {
    Arc::new(Answers {
        values: Mutex::new(values.into()),
        calls: AtomicUsize::new(0),
    })
}
fn request_wat(request: &NetworkRequest) -> String {
    let bytes = rtk_codec::to_vec(request).unwrap();
    let escaped = bytes
        .iter()
        .map(|b| format!("\\{b:02x}"))
        .collect::<String>();
    format!(
        r#"(module
      (import "rtk" "http" (func $http (param i64 i64 i64) (result i64)))
      (import "rtk" "buffer_read" (func $read (param i64 i64 i64) (result i64)))
      (import "rtk" "emit" (func $emit (param i64 i64 i64) (result i64)))
      (memory (export "memory") 1) (data (i32.const 0) "{escaped}")
      (func (export "run") (result i32) (local $len i64)
        i64.const 0 i64.const {} i64.const 0 call $http
        i64.const 8192 i64.const {} call $read local.set $len
        i64.const 8192 local.get $len i64.const 0 call $emit drop local.get $len i32.wrap_i64))"#,
        bytes.len(),
        request.response_limit
    )
}
fn instance(
    host: &dyn ExtensionHost,
    origin: &str,
    request: &NetworkRequest,
    services: HostServices,
    budgets: Budgets,
) -> ExtensionInstance {
    let caps = [
        Capability::Network {
            origin: origin.into(),
        },
        Capability::Output,
    ];
    let mut m = manifest(caps.clone());
    m.side = Side::Broker;
    let inst = ExtensionInstance::install(
        RegistrationId::from_bytes([4; 16]),
        compiled(host, m, &request_wat(request)),
        isolated_placement(),
        budgets,
        services,
    )
    .unwrap();
    inst.acknowledge_declaration(inst.declaration().unwrap())
        .unwrap();
    authorize(&inst, caps);
    inst
}
async fn read_request(stream: &mut (impl tokio::io::AsyncRead + Unpin)) {
    let mut bytes = vec![];
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(stream.read_u8().await.unwrap());
        assert!(bytes.len() < 32768);
    }
    let headers = String::from_utf8(bytes).unwrap();
    let len = headers
        .lines()
        .find_map(|l| {
            l.to_lowercase()
                .strip_prefix("content-length:")
                .map(|s| s.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    stream.read_exact(&mut vec![0; len]).await.unwrap();
}
async fn call(inst: &ExtensionInstance) -> Result<InvocationResult> {
    let inst = inst.clone();
    tokio::task::spawn_blocking(move || inst.invoke(scope(), InvocationInput::Empty))
        .await
        .unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn pinned_tls_request_is_journaled_and_dns_changes_are_revalidated() {
    if !isolate_test_with_network("pinned_tls_request_is_journaled_and_dns_changes_are_revalidated")
        .await
    {
        return;
    }
    for host in [network_host()] {
        let tls = Tls::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!(
            "https://sink.test:{}",
            listener.local_addr().unwrap().port()
        );
        let dns = dns(vec![
            vec!["127.0.0.1".parse().unwrap()],
            vec!["169.254.169.254".parse().unwrap()],
        ]);
        let journal = Arc::new(Journal::default());
        let services = HostServices {
            network: Some(tls.network(&origin, dns.clone(), true)),
            gateway: Some(journal.clone()),
            async_runtime: Some(tokio::runtime::Handle::current()),
            ..HostServices::default()
        };
        let config = rtk_net::tls::server_config(&tls.identity, None, tls.clock.clone()).unwrap();
        let observe = journal.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = tokio_rustls::TlsAcceptor::from(config)
                .accept(tcp)
                .await
                .unwrap();
            read_request(&mut stream).await;
            assert_eq!(observe.started.lock().unwrap().len(), 1);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await
                .unwrap();
        });
        let req = NetworkRequest {
            destination: format!("{origin}/api"),
            body: b"data".to_vec(),
            response_limit: 128,
        };
        let inst = instance(&*host, &origin, &req, services, Budgets::default());
        let out = call(&inst).await.unwrap();
        assert_eq!(&*out.output[0].bytes, b"ok");
        server.await.unwrap();
        assert_eq!(journal.finished.lock().unwrap()[0], OutcomeStatus::Done);
        assert!(call(&inst).await.is_err());
        assert_eq!(dns.calls.load(Ordering::SeqCst), 2);
        let replacement = compiled(
            &*host,
            {
                let mut m = manifest([]);
                m.side = Side::Broker;
                m
            },
            &module(&[], "i32.const 0"),
        );
        let report = inst
            .hot_swap(replacement, vec![], None, DurationMs::ZERO)
            .unwrap();
        assert!(report.effects.is_empty());
        assert_eq!(inst.usage().unwrap().host_allocation, 0);
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn origin_private_address_and_external_budgets_fail_closed() {
    if !isolate_test_with_network("origin_private_address_and_external_budgets_fail_closed").await {
        return;
    }
    let tls = Tls::new();
    let origin = "https://sink.test";
    let answers = dns(vec![vec!["127.0.0.1".parse().unwrap()]]);
    let journal = Arc::new(Journal::default());
    let services = HostServices {
        network: Some(tls.network(origin, answers.clone(), false)),
        gateway: Some(journal.clone()),
        async_runtime: Some(tokio::runtime::Handle::current()),
        ..HostServices::default()
    };
    let host = network_host();
    for destination in [
        "https://other.test/api",
        "https://2130706433/api",
        "https://sink.test/api",
    ] {
        let req = NetworkRequest {
            destination: destination.into(),
            body: vec![],
            response_limit: 128,
        };
        let inst = instance(&*host, origin, &req, services.clone(), Budgets::default());
        assert!(call(&inst).await.is_err());
    }
    assert_eq!(answers.calls.load(Ordering::SeqCst), 1);
    for bytes in [false, true] {
        let mut b = Budgets::default();
        if bytes {
            b.instance.external_bytes = 10;
        } else {
            b.instance.external_requests = 0;
        }
        let req = NetworkRequest {
            destination: format!("{origin}/api"),
            body: vec![],
            response_limit: 128,
        };
        let inst = instance(&*host, origin, &req, services.clone(), b);
        assert_eq!(
            call(&inst).await.err().unwrap().outcome(),
            Outcome::ExtensionBudgetExceeded {
                axis: MeterAxis::ExternalRequests
            }
        );
        let healthy = ExtensionInstance::install(
            RegistrationId::from_bytes([6; 16]),
            compiled(&*host, manifest([]), &module(&[], "i32.const 19")),
            isolated_placement(),
            Budgets::default(),
            HostServices::default(),
        )
        .unwrap();
        assert_eq!(
            healthy
                .invoke(scope(), InvocationInput::Empty)
                .unwrap()
                .value,
            19
        );
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_and_oversized_responses_are_not_consumed() {
    if !isolate_test_with_network("redirects_and_oversized_responses_are_not_consumed").await {
        return;
    }
    for (response, response_limit) in [
        (
            b"HTTP/1.1 302 Found\r\nlocation: https://elsewhere.test/\r\ncontent-length: 0\r\n\r\n"
                .to_vec(),
            16,
        ),
        (
            b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n012345678901234567890123456789"
                .to_vec(),
            16,
        ),
        (
            b"HTTP/1.1 200 OK\r\ncontent-length: 65537\r\n\r\n".to_vec(),
            131072,
        ),
    ] {
        let tls = Tls::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!(
            "https://sink.test:{}",
            listener.local_addr().unwrap().port()
        );
        let answers = dns(vec![vec!["127.0.0.1".parse().unwrap()]]);
        let journal = Arc::new(Journal::default());
        let services = HostServices {
            network: Some(tls.network(&origin, answers.clone(), true)),
            gateway: Some(journal),
            async_runtime: Some(tokio::runtime::Handle::current()),
            ..HostServices::default()
        };
        let config = rtk_net::tls::server_config(&tls.identity, None, tls.clock).unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut s = tokio_rustls::TlsAcceptor::from(config)
                .accept(tcp)
                .await
                .unwrap();
            read_request(&mut s).await;
            s.write_all(&response).await.unwrap();
        });
        let req = NetworkRequest {
            destination: format!("{origin}/api"),
            body: vec![],
            response_limit,
        };
        let inst = instance(
            &*network_host(),
            &origin,
            &req,
            services,
            Budgets::default(),
        );
        assert!(call(&inst).await.is_err());
        server.await.unwrap();
        assert_eq!(answers.calls.load(Ordering::SeqCst), 1);
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn swap_preserves_ambiguous_external_effect_and_cancels_socket() {
    if !isolate_test_with_network("swap_preserves_ambiguous_external_effect_and_cancels_socket")
        .await
    {
        return;
    }
    let tls = Tls::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!(
        "https://sink.test:{}",
        listener.local_addr().unwrap().port()
    );
    let journal = Arc::new(Journal::default());
    let services = HostServices {
        network: Some(tls.network(&origin, dns(vec![vec!["127.0.0.1".parse().unwrap()]]), true)),
        gateway: Some(journal.clone()),
        async_runtime: Some(tokio::runtime::Handle::current()),
        ..HostServices::default()
    };
    let config = rtk_net::tls::server_config(&tls.identity, None, tls.clock).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut s = tokio_rustls::TlsAcceptor::from(config)
            .accept(tcp)
            .await
            .unwrap();
        read_request(&mut s).await;
        tx.send(()).unwrap();
        let mut b = [0];
        let result = s.read(&mut b).await;
        assert!(matches!(result, Ok(0) | Err(_)));
    });
    let req = NetworkRequest {
        destination: format!("{origin}/api"),
        body: vec![],
        response_limit: 128,
    };
    let host = network_host();
    let inst = instance(&*host, &origin, &req, services, Budgets::default());
    let caller = inst.clone();
    let task = tokio::task::spawn_blocking(move || caller.invoke(scope(), InvocationInput::Empty));
    rx.await.unwrap();
    let mut m = manifest([]);
    m.side = Side::Broker;
    let new = compiled(&*host, m, &module(&[], "i32.const 1"));
    let swapper = inst.clone();
    let report =
        tokio::task::spawn_blocking(move || swapper.hot_swap(new, vec![], None, DurationMs::ZERO))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(report.effects.len(), 1);
    assert_eq!(report.effects[0].status, OutcomeStatus::Unknown);
    assert_eq!(
        report.effects[0].outcome,
        Some(Outcome::OutcomeUnknown { reason: None })
    );
    assert_eq!(journal.started.lock().unwrap().len(), 1);
    assert!(task.await.unwrap().is_err());
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_destination_windows_persist_across_calls_and_reset_at_boundary() {
    if !isolate_test_with_network(
        "per_destination_windows_persist_across_calls_and_reset_at_boundary",
    )
    .await
    {
        return;
    }
    let tls = Tls::new();
    let origin = "https://sink.test";
    let clock = Arc::new(rtk_env::ManualClock::new(Timestamp::UNIX_EPOCH));
    let journal = Arc::new(Journal {
        deny: true,
        ..Journal::default()
    });
    let services = HostServices {
        clock: clock.clone(),
        network: Some(tls.network(origin, dns(vec![vec!["127.0.0.1".parse().unwrap()]]), false)),
        gateway: Some(journal),
        async_runtime: Some(tokio::runtime::Handle::current()),
    };
    let mut budgets = Budgets::default();
    budgets.instance.external_requests = 1;
    budgets.instance.external_window = DurationMs::from_millis(10);
    let req = NetworkRequest {
        destination: format!("{origin}/api"),
        body: vec![],
        response_limit: 16,
    };
    let inst = instance(&*network_host(), origin, &req, services, budgets);
    assert_eq!(
        call(&inst).await.err().unwrap().outcome(),
        Outcome::JournalUnavailable
    );
    assert_eq!(
        call(&inst).await.err().unwrap().outcome(),
        Outcome::ExtensionBudgetExceeded {
            axis: MeterAxis::ExternalRequests
        }
    );
    clock.advance(DurationMs::from_millis(10));
    assert_eq!(
        call(&inst).await.err().unwrap().outcome(),
        Outcome::JournalUnavailable
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_acknowledgment_does_not_establish_external_effect_completion() {
    if !isolate_test_with_network(
        "http_acknowledgment_does_not_establish_external_effect_completion",
    )
    .await
    {
        return;
    }
    let tls = Tls::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!(
        "https://sink.test:{}",
        listener.local_addr().unwrap().port()
    );
    let journal = Arc::new(Journal {
        unproven: true,
        ..Journal::default()
    });
    let services = HostServices {
        network: Some(tls.network(&origin, dns(vec![vec!["127.0.0.1".parse().unwrap()]]), true)),
        gateway: Some(journal.clone()),
        async_runtime: Some(tokio::runtime::Handle::current()),
        ..HostServices::default()
    };
    let config = rtk_net::tls::server_config(&tls.identity, None, tls.clock).unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(config)
            .accept(tcp)
            .await
            .unwrap();
        read_request(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let req = NetworkRequest {
        destination: format!("{origin}/api"),
        body: vec![],
        response_limit: 16,
    };
    let instance = instance(
        &*network_host(),
        &origin,
        &req,
        services,
        Budgets::default(),
    );
    assert_eq!(
        call(&instance).await.err().unwrap().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    server.await.unwrap();
    assert_eq!(journal.finished.lock().unwrap()[0], OutcomeStatus::Unknown);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn report_slot_is_reserved_before_durable_begin() {
    if !isolate_test_with_network("report_slot_is_reserved_before_durable_begin").await {
        return;
    }
    let tls = Tls::new();
    let origin = "https://sink.test";
    let (tx, entered) = tokio::sync::oneshot::channel();
    let block = Arc::new(BeginBlock {
        entered: Mutex::new(Some(tx)),
        release: tokio::sync::Notify::new(),
    });
    let journal = Arc::new(Journal {
        block_begin: Some(block.clone()),
        fail_finish: true,
        ..Journal::default()
    });
    let services = HostServices {
        network: Some(tls.network(origin, dns(vec![vec!["127.0.0.1".parse().unwrap()]]), false)),
        gateway: Some(journal.clone()),
        async_runtime: Some(tokio::runtime::Handle::current()),
        ..HostServices::default()
    };
    let mut budgets = Budgets::default();
    budgets.instance.external_requests = 512;
    budgets.instance.external_bytes = 1024 * 1024;
    let request = NetworkRequest {
        destination: format!("{origin}/api"),
        body: vec![],
        response_limit: 16,
    };
    let inst = instance(&*network_host(), origin, &request, services, budgets);
    for _ in 0..255 {
        assert!(call(&inst).await.is_err());
    }
    let last = inst.clone();
    let pending = tokio::task::spawn_blocking(move || last.invoke(scope(), InvocationInput::Empty));
    entered.await.unwrap();
    let excess = call(&inst).await.err().unwrap().outcome();
    block.release.notify_one();
    assert_eq!(excess, Outcome::Overloaded);
    assert!(pending.await.unwrap().is_err());
    assert_eq!(journal.next.load(Ordering::SeqCst), 256);
    let mut m = manifest([]);
    m.side = Side::Broker;
    let new = compiled(&*network_host(), m, &module(&[], "i32.const 0"));
    let report = inst.hot_swap(new, vec![], None, DurationMs::ZERO).unwrap();
    assert_eq!(report.effects.len(), 256);
    assert!(inst.usage().unwrap().host_allocation > 0);
    for effect in report.effects {
        inst.acknowledge_effect(effect.attempt.attempt_id).unwrap();
    }
    assert_eq!(inst.usage().unwrap().host_allocation, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn uncooperative_native_service_leaves_instance_closed_after_quiesce_timeout() {
    if !isolate_test_with_network(
        "uncooperative_native_service_leaves_instance_closed_after_quiesce_timeout",
    )
    .await
    {
        return;
    }
    let tls = Tls::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!(
        "https://sink.test:{}",
        listener.local_addr().unwrap().port()
    );
    let (tx, entered) = tokio::sync::oneshot::channel();
    let block = Arc::new(NativeBlock {
        entered: Mutex::new(Some(tx)),
        released: Mutex::new(false),
        wake: std::sync::Condvar::new(),
    });
    let journal = Arc::new(Journal {
        block_classifier: Some(block.clone()),
        ..Journal::default()
    });
    let services = HostServices {
        network: Some(tls.network(&origin, dns(vec![vec!["127.0.0.1".parse().unwrap()]]), true)),
        gateway: Some(journal),
        async_runtime: Some(tokio::runtime::Handle::current()),
        ..HostServices::default()
    };
    let config = rtk_net::tls::server_config(&tls.identity, None, tls.clock).unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(config)
            .accept(tcp)
            .await
            .unwrap();
        read_request(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let request = NetworkRequest {
        destination: format!("{origin}/api"),
        body: vec![],
        response_limit: 16,
    };
    let inst = instance(
        &*network_host(),
        &origin,
        &request,
        services,
        Budgets::default(),
    );
    let worker = inst.clone();
    let pending =
        tokio::task::spawn_blocking(move || worker.invoke(scope(), InvocationInput::Empty));
    entered.await.unwrap();
    let mut m = manifest([]);
    m.side = Side::Broker;
    let module = compiled(&*network_host(), m, &module(&[], "i32.const 0"));
    let swapper = inst.clone();
    let result = tokio::task::spawn_blocking(move || {
        swapper.hot_swap(module, vec![], None, DurationMs::ZERO)
    })
    .await
    .unwrap();
    *block.released.lock().unwrap() = true;
    block.wake.notify_all();
    assert!(matches!(result, Err(Error::QuiesceTimeout)));
    assert!(matches!(
        inst.invoke(scope(), InvocationInput::Empty),
        Err(Error::Quiescing)
    ));
    assert!(pending.await.unwrap().is_err());
    server.await.unwrap();
    assert_eq!(inst.active_invocations().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn definitive_effects_release_report_slots_without_acknowledgment() {
    if !isolate_test_with_network("definitive_effects_release_report_slots_without_acknowledgment")
        .await
    {
        return;
    }
    let tls = Tls::new();
    let origin = "https://sink.test";
    let journal = Arc::new(Journal::default());
    let mut budgets = Budgets::default();
    budgets.instance.external_requests = 400;
    let inst = instance(
        &*network_host(),
        origin,
        &NetworkRequest {
            destination: format!("{origin}/api"),
            body: vec![],
            response_limit: 16,
        },
        HostServices {
            network: Some(tls.network(
                origin,
                dns(vec![vec!["127.0.0.1".parse().unwrap()]]),
                false,
            )),
            gateway: Some(journal.clone()),
            async_runtime: Some(tokio::runtime::Handle::current()),
            ..HostServices::default()
        },
        budgets,
    );
    for _ in 0..300 {
        let error = call(&inst).await.err().unwrap();
        assert_ne!(error.outcome(), Outcome::Overloaded);
        assert_eq!(inst.usage().unwrap().host_allocation, 0);
    }
    assert_eq!(journal.finished.lock().unwrap().len(), 300);
}
