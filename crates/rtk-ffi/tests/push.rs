//! Content-free push (PRD §5): an app on the C ABI registers the token its platform issued; a
//! real broker pings it through FCM while it sleeps, and stops when the app withdraws.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-e2e/tests/support/broker_pki.rs"]
mod pki;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "support/surface.rs"]
mod surface;

use common::{Backend, Env, Start, WAIT};
use rtk_proto::{Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose};
use rtk_types::WakeLevel;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// One app process: a C client over the endpoint, connected to the broker.
struct App(u64);

impl App {
    fn start(endpoint: &rtk_sdk::Endpoint, env: &Env, broker: std::net::SocketAddr) -> Self {
        let app = Self::offline(endpoint);
        app.connect(env, broker);
        app
    }

    fn offline(endpoint: &rtk_sdk::Endpoint) -> Self {
        let configuration = rtk_ffi::prepare_existing(endpoint.clone()).unwrap();
        let client = surface::success(rtk_ffi::rtk_client_create(configuration));
        surface::success(rtk_ffi::rtk_free(configuration));
        Self(client)
    }

    fn connect(&self, env: &Env, broker: std::net::SocketAddr) {
        let document = serde_json::to_vec(&json!({
            "endpoint": format!("wss://{broker}/v1/ws"),
            "ca": env.ca.cert_der().to_vec(),
            "addresses": [broker.ip()],
        }))
        .unwrap();
        // SAFETY: the document is initialized, immutable and live for the synchronous call.
        let connector = surface::success(unsafe {
            rtk_ffi::rtk_connector_wss(document.as_ptr(), document.len())
        });
        surface::success(rtk_ffi::rtk_client_connect(self.0, connector));
        surface::success(rtk_ffi::rtk_free(connector));
    }

    fn call(&self, request: Value) -> Value {
        surface::value(self.0, request)
    }

    /// Wait until the broker answered the current registration.
    fn settled(&self) -> Value {
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            let status = self.call(json!({"op": "push-status"}));
            if status["state"] != "pending" {
                return status;
            }
            assert!(std::time::Instant::now() < deadline, "the broker answers");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn close(self) {
        surface::success(rtk_ffi::rtk_free(self.0));
    }
}

#[test]
fn an_app_on_the_c_abi_is_pinged_while_it_sleeps_and_not_after_it_withdraws() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let env = runtime.block_on(Env::new(Backend::Sqlite)).unwrap();
    let (pki, anchor) = pki::broker_pki(&env);
    let fake = runtime.block_on(common::fcm::FcmFake::start(&env.cert));
    let push = || -> Option<Arc<dyn rtk_broker::PushDispatcher>> {
        let fcm = rtk_broker::Fcm::new(
            &fake.service_account(),
            fake.network(env.ca.cert_der()),
            &fake.origin(),
            Arc::new(rtk_env::SystemClock),
        )
        .unwrap();
        Some(Arc::new(rtk_broker::ProviderPush::new(None, Some(fcm))))
    };
    let start = || Start {
        push: push(),
        trust: Some(vec![anchor.clone()]),
        limits: rtk_broker::config::Limits {
            wake_window_ms: 1,
            compute_threads: 2,
            ..Default::default()
        },
        ..Start::default()
    };
    let broker = runtime.block_on(env.start(start()));
    let (alice, mut phone, alice_client, space) = runtime.block_on(async {
        let alice = sdk::Member::enroll(&pki, 8801, PrincipalKind::Human).await;
        let phone = sdk::Member::enroll(&pki, 8802, PrincipalKind::Human).await;
        for member in [&alice, &phone] {
            let identity = member.endpoint.identity().await.unwrap();
            let entry = common::kt_entry_of(
                member.principal,
                &identity.credential,
                &[&identity.certificate],
            );
            let listed = rtk_kt::LookupIdentifier::Principal(member.principal);
            broker.running.kt_append(listed, entry).await;
        }
        sdk::introduce(&alice, &phone).await;
        let connect = |member: &sdk::Member| {
            BrokerClient::start_bootstrap(
                member.endpoint.clone(),
                pki::connector(
                    sdk::loopback_network(&env.ca, pki.clock.clone(), &[broker.addr.port()]),
                    broker.addr,
                ),
            )
        };
        let alice_client = connect(&alice);
        let phone_client = connect(&phone);
        alice_client.connected(WAIT).await.unwrap();
        phone_client.connected(WAIT).await.unwrap();
        let space = alice
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Direct),
                rtk_sdk::SpaceKind::Direct {
                    peer: phone.principal,
                },
            )
            .await
            .unwrap();
        alice
            .endpoint
            .publish_space(&alice_client, space)
            .await
            .unwrap();
        alice_client.flush();
        phone_client.flush();
        sdk::join(&pki, &alice, &alice_client, &phone, space).await;
        phone_client.close().await;
        (alice, phone, alice_client, space)
    });
    let target = phone.principal;
    let wake = |text: &str| {
        let text = text.to_owned();
        runtime.block_on(async {
            let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Text(TextPayload {
                    text,
                    supersedes: None,
                }),
            );
            compose.wake = WakeLevel::Normal;
            compose.wake_targets = [target].into();
            let id = alice.endpoint.send(compose).await.unwrap();
            alice_client.wait_accepted(id, WAIT).await.unwrap();
        });
    };
    let pinged = |count: usize| {
        let deadline = std::time::Instant::now() + WAIT;
        while fake.messages().len() < count && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(common::QUIET);
        assert_eq!(fake.messages().len(), count);
    };

    let app = App::start(&phone.endpoint, &env, broker.addr);
    assert_eq!(app.call(json!({"op": "push-status"}))["state"], "absent");
    // This broker has no Apple credentials, and says so.
    app.call(json!({"op": "register-push", "platform": "apns", "token": "ab12"}));
    let refused = app.settled();
    assert_eq!(refused["state"], "refused");
    assert_eq!(refused["outcome"], "capability-absent");
    app.call(json!({"op": "register-push", "platform": "fcm", "token": "fcm-phone"}));
    assert_eq!(
        app.settled(),
        json!({"state": "registered", "platform": "fcm"})
    );
    app.close();
    std::thread::sleep(common::QUIET);

    wake("a private sentence");
    pinged(1);
    let ping = &fake.messages()[0];
    assert_eq!(ping["message"]["token"], "fcm-phone");
    assert!(!ping.to_string().contains("private sentence"));

    // Charge the ping before starting WSS. Reopening the phone must not refill its budget.
    let limits = rtk_sdk::WakeLimits {
        per_sender: 1,
        per_recipient: 1,
        window: rtk_types::DurationMs::from_hours(1),
    };
    runtime.block_on(phone.reopen_with_wake(&pki, limits));
    let app = App::offline(&phone.endpoint);
    let callback = json!({"op":"receive-push-ping"});
    assert_eq!(app.call(callback.clone())["state"], "connect");
    app.connect(&env, broker.addr);
    assert_eq!(app.call(callback.clone())["state"], "rate-limited");
    let deadline = std::time::Instant::now() + WAIT;
    while app
        .call(json!({"op": "inbox"}))
        .to_string()
        .matches("header_digest")
        .count()
        == 0
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the message is fetched"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    app.close();
    runtime.block_on(phone.reopen_with_wake(&pki, limits));
    let app = App::offline(&phone.endpoint);
    assert_eq!(app.call(callback)["state"], "rate-limited");
    app.connect(&env, broker.addr);
    assert_eq!(app.settled()["state"], "registered");
    app.call(json!({"op": "withdraw-push"}));
    assert_eq!(app.call(json!({"op": "push-status"}))["state"], "absent");
    std::thread::sleep(common::QUIET);
    app.close();
    std::thread::sleep(common::QUIET);
    wake("nobody is told");
    pinged(1);

    runtime.block_on(async {
        alice_client.close().await;
        broker.stop().await;
    });
}
