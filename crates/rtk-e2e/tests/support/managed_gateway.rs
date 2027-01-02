//! The gateway as a daemon's operator installs, updates, starts and examines it (PRD §25 A1, B2):
//! only a release its channel's authority signed ever runs.
use crate::{
    enroll,
    gateway_service::{Curl, GatewayService, rand_id},
    organization::Organization,
};
use rtk_types::{DeviceId, ReachClass};
use serde_json::{Value, json};

/// The gateway's own release channel, serving whatever `offered` holds now.
struct Channel {
    offered: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    log: rtk_kt::RecordLog<rtk_kt::MemoryStore>,
    task: tokio::task::JoinHandle<()>,
}

impl Channel {
    /// Serve the channel, and put its pinned trust where the operator's installer would.
    async fn provision(ca: &rtk_testkit::TestCa, state: &std::path::Path) -> Self {
        let certificate = ca.issue_localhost();
        let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
            certificate.chain(),
            zeroize::Zeroizing::new(certificate.key_der().secret_der().to_vec()),
        )
        .unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(
            rtk_net::tls::server_config(&identity, None, std::sync::Arc::new(rtk_env::SystemClock))
                .unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let offered = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let served = offered.clone();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let Ok(stream) = tls.accept(stream).await else {
                    continue;
                };
                let body = bytes::Bytes::from(served.lock().unwrap().clone());
                let service = hyper::service::service_fn(move |_| {
                    let body = body.clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(body),
                        ))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            }
        });
        let directory = state.join("gateway");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("channel.rce"),
            rtk_codec::to_vec(&rtkd_core::release::ReleaseConfiguration {
                trust: crate::release::trust(),
                genesis: None,
                installer_artifact: None,
                endpoint: format!("https://{address}/gateway"),
                ca: vec![ca.cert_der().as_ref().to_vec()],
                addresses: vec![address.ip()],
            })
            .unwrap(),
        )
        .unwrap();
        Self {
            offered,
            log: rtk_kt::RecordLog::open("release.example/log".into(), rtk_kt::MemoryStore::new())
                .unwrap(),
            task,
        }
    }

    fn offer(&self, package: &rtkd_core::release::ReleasePackage) {
        *self.offered.lock().unwrap() = rtk_codec::to_vec(package).unwrap();
    }
}

/// The outcome of an operation that did not complete.
fn refused(organization: &Organization, operation: &str, input: &Value) -> String {
    let reply = organization.reply(operation, input);
    assert_eq!(reply["status"], "reported", "{operation}: {reply}");
    reply["outcome"].as_str().unwrap().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_runs_only_the_gateway_release_it_verified() {
    let ca = rtk_testkit::TestCa::new();
    let organization = Organization::start().await;
    let gateway = GatewayService::new(&organization.connection(), &ca).await;
    let declared = gateway
        .ask("declare", &["Acme Gateways", "Acme hosting account"])
        .unwrap();
    let principal = enroll(&organization, &gateway);
    // The operator gives its daemon the configuration of the gateway it is to run.
    let state = organization.operator_state();
    // It also names the authority whose examinations of assistants count.
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(gateway.config()).unwrap()).unwrap();
    config["release_trust"] = serde_json::to_value(crate::release::trust()).unwrap();
    std::fs::write(state.join("gateway.json"), config.to_string()).unwrap();
    let listen = format!("127.0.0.1:{}", gateway.port);
    let request = json!({
        "operator": "Acme Gateways", "infrastructure": "Acme hosting account",
        "custodian": declared["device"], "listen": listen,
    });

    // Whatever lies beside the daemon is not the gateway: it must come from the channel, and be
    // the release that was verified.
    assert_eq!(
        refused(&organization, "gateway.start", &request),
        "target-unavailable"
    );
    assert_eq!(
        refused(&organization, "gateway.install", &json!({})),
        "target-unavailable",
        "no channel is provisioned"
    );
    let mut channel = Channel::provision(&ca, &state).await;
    // The program itself, since the daemon compares what runs. What follows its image changes nothing.
    let release = |note: &str| {
        let mut program = std::fs::read(gateway.program()).unwrap();
        program.extend_from_slice(note.as_bytes());
        program
    };
    let first = crate::release::package(&mut channel.log, 1, &release("release one"), None);
    let mut unsigned = first.clone();
    unsigned.update.signatures.pop();
    channel.offer(&unsigned);
    refused(&organization, "gateway.install", &json!({}));
    let installed = state.join("gateway/rtk-gateway");
    assert!(
        !installed.exists(),
        "an unverified release is never written"
    );
    channel.offer(&first);
    let view = organization.rtk(&["gateway", "install"]);
    assert_eq!(
        (&view["version"], &view["restart_required"]),
        (&json!(1), &json!(false))
    );
    let verified = std::fs::read(&installed).unwrap();
    std::fs::write(&installed, release("something else")).unwrap();
    assert_eq!(
        refused(&organization, "gateway.start", &request),
        "policy-denied",
        "a replaced program is not started"
    );
    std::fs::write(&installed, verified).unwrap();

    let started = organization.operation("gateway.start", &request);
    assert_eq!(started["principal"], json!(principal));
    assert_eq!(started["delegates"], json!([]));
    // What runs is the verified copy and not whatever is at that path.
    #[cfg(target_os = "linux")]
    {
        let own = state.display().to_string();
        let running: Vec<_> = std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|process| {
                let process = process.ok()?.path();
                let command = std::fs::read(process.join("cmdline")).ok()?;
                String::from_utf8_lossy(&command)
                    .contains(&format!("managed\0{own}"))
                    .then(|| std::fs::read_link(process.join("exe")).unwrap())
            })
            .collect();
        assert_eq!(running.len(), 1, "{running:?}");
        assert!(running[0].starts_with("/memfd:rtk-gateway"), "{running:?}");
    }
    assert_eq!(organization.operation("gateway.start", &request), started);
    assert_eq!(organization.rtk(&["gateway", "status"]), started);
    let mut wrong = request.clone();
    wrong["custodian"] = json!(DeviceId::from_bytes(rand_id()));
    assert_eq!(
        refused(&organization, "gateway.start", &wrong),
        "policy-denied"
    );
    let curl = Curl::new(&gateway, &ca);
    assert_eq!(curl.get("/").0, 200);

    // An update is verified the same way, and takes effect at the next start.
    let second = crate::release::package(
        &mut channel.log,
        2,
        &release("release two"),
        Some(first.update.checkpoint.head()),
    );
    channel.offer(&second);
    let updated = organization.rtk(&["gateway", "install"]);
    assert_eq!(
        (&updated["version"], &updated["restart_required"]),
        (&json!(2), &json!(true))
    );
    assert_eq!(organization.rtk(&["gateway", "status"]), started);
    channel.offer(&first);
    // The channel cannot roll the gateway back.
    refused(&organization, "gateway.install", &json!({}));

    examinations(&organization, &curl, &mut channel);
    organization.rtk(&["gateway", "stop"]);
    assert!(tokio::net::TcpStream::connect(&listen).await.is_err());
    assert_eq!(
        refused(&organization, "gateway.status", &json!({})),
        "target-unavailable"
    );
    organization.operation("gateway.start", &request);
    assert_eq!(curl.get("/").0, 200);
    organization.rtk(&["gateway", "stop"]);
    channel.task.abort();
}

/// A hosted assistant leaves `unexamined` only through a record the release authority signed,
/// and an operator's own failed check closes it again (§25 A1).
fn examinations(organization: &Organization, curl: &Curl, channel: &mut Channel) {
    use rtk_gateway::classification::{Assistant, Classification, ExaminationRecord};
    let public = || {
        let (_, body) = curl.get("/classification/muse");
        serde_json::from_str::<Value>(&body).unwrap()["display"]["reach"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(public(), "not yet examined");
    let mut classification = Classification::unexamined(Assistant::Muse);
    classification
        .record(
            ReachClass::R1,
            rtk_env::Clock::now(&rtk_env::SystemClock),
            [1; 32],
            "test envelope".into(),
            "test suite result".into(),
            "test wake probe".into(),
            true,
        )
        .unwrap();
    let release = crate::release::package(
        &mut channel.log,
        3,
        &rtk_codec::to_vec(&classification).unwrap(),
        None,
    )
    .update;
    let request = |record: &ExaminationRecord| json!({"assistant": "muse", "record": record});
    let mut forged = ExaminationRecord {
        classification: classification.clone(),
        release: release.clone(),
    };
    forged.classification.envelope = "another envelope".into();
    assert_eq!(
        refused(organization, "gateway.examine", &request(&forged)),
        "signature-invalid"
    );
    assert_eq!(public(), "not yet examined");
    let record = ExaminationRecord {
        classification,
        release,
    };
    let view = organization.operation("gateway.examine", &request(&record));
    assert_eq!(view["delegates_permitted"], true);
    let reach = view["reach"].as_str().unwrap();
    assert!(reach.starts_with("R1 ("), "{reach}");
    assert_eq!(public(), reach);
    let failed = organization.operation(
        "gateway.examine",
        &json!({"assistant": "muse", "record": null}),
    );
    assert_eq!(failed["delegates_permitted"], false);
    assert!(public().starts_with("not shown ("));
}
