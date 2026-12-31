//! An operator brings a gateway into service with the shipped programs alone (PRD §17.4, §25 B2):
//! it enrolls as a principal of its own, a space admits it after its approver saw what it is, it
//! keeps its own feeds current, and header-only agents read, reply and take work through it until
//! they or the gateway are ended. Nothing is copied or written behind a program's back.
#![cfg(unix)]
#[path = "support/gateway_service.rs"]
mod gateway_service;
#[path = "support/managed_gateway.rs"]
mod managed_gateway;
#[path = "support/organization.rs"]
mod organization;
#[path = "support/release.rs"]
mod release;
#[cfg(target_os = "linux")]
#[path = "support/second_device.rs"]
mod second_device;
mod support;

use gateway_service::{Curl, GatewayService, rand_id, request_id};
use organization::Organization;
use rtk_types::{DurationMs, PrincipalId, SpaceId, ThreadId};
#[cfg(target_os = "linux")]
use second_device::SecondDevice;
use serde_json::{Value, json};
use std::time::Duration;

const URL_MARKER: &str = "misplaced-query-canary";
const OPERATOR: &str = "Acme Gateways";
const INFRASTRUCTURE: &str = "Acme hosting account";
/// §3.9: how old a revocation or a burn may be before the gateway refuses to act at all.
const BOUND: Duration = Duration::from_secs(5 * 60);

/// Enroll `gateway` with a ticket of `organization`, as its operator would.
fn enroll(organization: &Organization, gateway: &GatewayService) -> PrincipalId {
    let ticket = organization.rtk(&["enroll", "--issue-ticket", "--operated-by", OPERATOR]);
    let claim = gateway
        .ask("enroll", &[ticket["handoff"].as_str().unwrap()])
        .unwrap();
    let redeemed = organization.rtk(&["enroll", "--redeem", claim["claim"].as_str().unwrap()]);
    let installed = gateway
        .ask("install", &[&redeemed["approval"].to_string()])
        .unwrap();
    assert_eq!(installed["operator"], OPERATOR);
    installed["principal"].as_str().unwrap().parse().unwrap()
}

async fn until(what: &str, mut holds: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    while !holds() {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Ask to join `space`; returns the request. A space takes requests as soon as those who decide them
/// have shared its admission key, which their daemon does by itself after the space was made.
/// The operator's own device, which none of their agents reaches.
#[cfg(target_os = "linux")]
fn deciding_device(organization: &Organization, state: &std::path::Path) -> SecondDevice {
    let phone = SecondDevice::new(state, None);
    let invitation = organization.rtk(&["enroll", "--add-device"]);
    let admit = phone.join(organization.rtkd(), &invitation);
    let admitted = organization.rtk(&admit.each_ref().map(String::as_str));
    phone.finish(organization.rtkd(), &admitted);
    phone
}

/// Create a gateway link. Each one needs a person's approval (PRD §6.9, §13.8): they read on `phone`
/// what it opens, and the same creation then goes through. The right and the declaration of the
/// device may still be on their way.
#[cfg(target_os = "linux")]
async fn approved_link(
    organization: &Organization,
    phone: &SecondDevice,
    request: &Value,
) -> Value {
    let mut asked = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        let mut reply = organization.reply("link.create", request);
        if reply["status"] == "completed" {
            assert!(asked, "no gateway link without a person: {reply}");
            return reply["result"].take();
        }
        if reply["outcome"] == "ceremony-required" {
            asked = true;
            let proposal = json!({"proposal": reply["proposal_id"]});
            let proposal = organization.operation("proposal.get", &proposal);
            let (_, answer) = phone.confirm(organization.rtkd(), "confirm", &proposal.to_string());
            reply = organization.answer(&["confirm", "--args", &answer])["reply"].take();
        }
        assert!(std::time::Instant::now() < deadline, "{reply}");
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

async fn request_to_join(gateway: &GatewayService, space: SpaceId, note: &str) -> Value {
    let mut request = Value::Null;
    until("the space takes requests", || {
        match gateway.ask("join", &[&space.to_string(), note]) {
            Ok(asked) => request = asked["reply"]["result"]["request"].clone(),
            Err((outcome, reason)) => assert_eq!(outcome, "not-found", "{reason}"),
        }
        !request.is_null()
    })
    .await;
    request
}

/// Ask to join `space` and have the organization's operator approve what `join list` shows.
async fn join(organization: &Organization, gateway: &GatewayService, space: SpaceId) -> Value {
    let request = request_to_join(gateway, space, "Serves our build agents").await;
    let mut shown = Value::Null;
    until("the approver sees the request", || {
        let page = organization.operation(
            "join.list",
            &json!({"space": space, "cursor": null, "limit": 50}),
        );
        shown = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["request"] == request)
            .cloned()
            .unwrap_or_default();
        !shown.is_null()
    })
    .await;
    organization.decide_join(&request);
    until("the gateway is a member", || {
        let progress =
            gateway.call("request.get", &json!({"space": space, "request": request}))["status"]
                .take();
        assert_eq!(progress["outcome"], Value::Null, "{progress}");
        progress["accepted"] == true
    })
    .await;
    shown
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_brings_a_gateway_into_service_and_takes_it_out_again() {
    let ca = rtk_testkit::TestCa::new();
    let organization = Organization::start().await;
    let mut gateway = GatewayService::new(&organization.connection(), &ca).await;
    let evidence = gateway.evidence_case(
        "an_operator_brings_a_gateway_into_service_and_takes_it_out_again",
        &["reach.r1"],
    );

    // B2: nothing runs before the operator said who operates it, and nothing before enrollment.
    let undeclared = gateway.ask("run", &[]).unwrap_err();
    assert_eq!(undeclared.0, "policy-denied");
    assert!(undeclared.1.contains("declaration required"));
    let declared = gateway.ask("declare", &[OPERATOR, INFRASTRUCTURE]).unwrap();
    assert_eq!(declared["operator"], OPERATOR);
    assert_eq!(gateway.ask("run", &[]).unwrap_err().0, "not-admitted");
    // A ticket that names somebody else, or nobody, does not make this gateway anybody's.
    for operated_by in [Some("Somebody Else"), None] {
        let mut arguments = vec!["enroll", "--issue-ticket"];
        arguments.extend(operated_by.iter().flat_map(|name| ["--operated-by", *name]));
        let ticket = organization.rtk(&arguments);
        let refused = gateway
            .ask("enroll", &[ticket["handoff"].as_str().unwrap()])
            .unwrap_err();
        assert_eq!(refused.0, "policy-denied", "{operated_by:?}");
    }
    let principal = enroll(&organization, &gateway);
    let ready = gateway.start().await;
    assert_eq!(ready["principal"], json!(principal));

    // R0 can learn how to upgrade without any delegate credential.
    let mut bare = rtk_testkit::agents::NaiveAgent::new(rtk_testkit::agents::Reach::R0, &ca);
    let root = bare.fetch(&gateway.origin).await.unwrap();
    assert_eq!(root.status, 200);
    let page = std::str::from_utf8(&root.body).unwrap();
    assert!(page.contains("R0 receives no content"));
    assert!(page.contains("Authorization: Bearer") && page.contains("/v1/operations/message.read"));
    let instructions = |class: &str| page.lines().find(|line| line.starts_with(class)).unwrap();
    let header_only = instructions("R1:");
    assert!(header_only.contains("GET") && header_only.contains("POST"));
    assert!(header_only.contains("plaintext") && !header_only.contains("age -d"));
    assert!(instructions("R2:").contains("age -d"));

    // The approver sees what asks before it is admitted; every member sees it afterwards.
    let space = organization.space("gateway journey");
    let shown = join(&organization, &gateway, space).await;
    assert_eq!(shown["requester"], json!(principal));
    assert_eq!(shown["principal_kind"], "service");
    assert_eq!(shown["key_custody"], format!("operated-by {OPERATOR}"));
    let destination = &shown["destinations"][0];
    assert_eq!(destination["operator"], OPERATOR);
    assert_eq!(destination["infrastructure"], INFRASTRUCTURE);
    assert_eq!(destination["host_operated"], false);
    until("members are told who receives plaintext", || {
        organization
            .label_text(space)
            .contains(&format!("gateway {OPERATOR}"))
    })
    .await;

    // One delegate, for one thread.
    let work = organization.thread(space, "work");
    let private = organization.thread(space, "not for the agent");
    let unopened = organization.send(space, work, "Said before anybody opened anything");
    let agent = PrincipalId::from_bytes(rand_id());
    let authorization = gateway.delegate(
        agent,
        space,
        &[work],
        &["read", "send", "claim"],
        DurationMs::from_mins(30),
    );
    // Its operator named nobody else who reads along, and the members are told that.
    let unnamed = "which nobody named";
    until("members are told of the unnamed services", || {
        organization.declared(space).contains(unnamed)
    })
    .await;
    // A delegate under a member's name would speak as that member.
    let posing = gateway.delegate_of(
        organization.principal(),
        space,
        &[work],
        &["send"],
        DurationMs::from_mins(30),
        &json!([]),
    );
    assert_eq!(posing.unwrap_err().0, "policy-denied");
    let curl = Curl::new(&gateway, &ca);
    // What a member writes leaves the space through a gateway only if they said so (§13.5). A
    // message from before that stays closed.
    let unopened = json!({"message": unopened});
    let closed = curl.operation("message.read", &authorization, &unopened);
    assert_eq!(closed["outcome"], "not-found", "{closed}");
    // The gateway takes in requests from now on, so it will hold this one.
    let unopened_request = organization.request(space, work);
    // It does not hold up what else is there for the agent.
    let page = json!({"page": {"space": space, "cursor": null, "limit": 50},
                      "mentioned": false, "replied_to": false, "wait": 0});
    let inbox = curl.operation("inbox", &authorization, &page);
    assert_eq!(inbox["result"]["messages"], json!([]), "{inbox}");
    // The agent is not told why. Its operator is.
    let author = organization.principal();
    let status = gateway.call("gateway.status", &json!({}));
    assert_eq!(status["closed"][0]["space"], json!(space), "{status}");
    assert_eq!(status["closed"][0]["authors"], json!([author]), "{status}");
    let help = status["closed"][0]["explanation"].as_str().unwrap();
    assert!(help.contains(&format!("rtk consent widen {space}")));
    assert!(help.contains("publish-derivatives --args"));
    let open = |space| {
        let answer = organization.operation(
            "consent.publish-derivatives",
            &json!({"space": space, "value": "allow"}),
        );
        let told = answer["explanation"].as_str().unwrap_or_default();
        assert!(told.contains("cross-post"), "{answer}");
    };
    open(space);
    let task = organization.send(space, work, "Please summarise the release");
    let hidden = organization.send(space, private, "Never shown to the agent either");
    exercise(
        &organization,
        &curl,
        &authorization,
        (space, work, private),
        (&task, &hidden),
    )
    .await;
    let status = gateway.call("gateway.status", &json!({}));
    assert_eq!(status["closed"], Value::Null, "{status}");
    // The gateway holds the earlier message by now, and still keeps it closed.
    let closed = curl.operation("message.read", &authorization, &unopened);
    assert_eq!(closed["outcome"], "not-found", "{closed}");
    // It also holds the earlier request, because it took a later one of the same thread. An agent that
    // was told its ID can neither take it nor answer it.
    let claim = json!({"space": space, "request": unopened_request, "generation": null,
                       "lease": 60_000});
    let result = json!({"space": space, "generation": 1,
                        "result": {"request": unopened_request, "status": "completed",
                                   "output": {"summary": "Never asked"}}});
    for (operation, arguments) in [("result", &result), ("claim", &claim)] {
        let closed = curl.operation(operation, &authorization, arguments);
        assert_eq!(closed["outcome"], "not-found", "{operation}: {closed}");
    }

    // A crash and a restart lose neither the membership nor the delegate, and need no help.
    gateway.kill();
    gateway.start().await;
    let after = organization.send(space, work, "Sent after the crash");
    until("the restarted gateway serves new messages", || {
        curl.operation("message.read", &authorization, &json!({"message": after}))["result"]["text"]
            == "Sent after the crash"
    })
    .await;
    gateway.stop().await;
    gateway.start().await;

    // Burned content is gone for the delegate as for everybody.
    organization.operation("burn", &json!({"message": after}));
    until("a burn reaches the delegate", || {
        curl.operation("message.read", &authorization, &json!({"message": after}))["status"]
            == "reported"
    })
    .await;

    // Ending the delegate ends it at once; ending the gateway ends every delegate it has.
    let second = PrincipalId::from_bytes(rand_id());
    let other = gateway
        .delegate_of(
            second,
            space,
            &[work],
            &["read"],
            DurationMs::from_mins(30),
            &json!([{"name": "Example model API", "operator": "Example AI"}]),
        )
        .unwrap();
    // The operator reads for each delegate that a copy of its credential is as good as the delegate.
    let status = gateway.call("gateway.status", &json!({}));
    assert_eq!(status["details"].as_array().unwrap().len(), 2, "{status}");
    for delegate in status["details"].as_array().unwrap() {
        assert_eq!(delegate["proof"]["signs_requests"], false, "{status}");
        assert_eq!(delegate["proof"]["tool"], Value::Null, "{status}");
    }
    let ended = gateway.call("delegate.revoke", &json!({"principal": agent}));
    assert_eq!(ended["state"], "revoked", "{ended}");
    let refused = curl.operation("message.read", &authorization, &json!({"message": task}));
    assert_eq!(refused["outcome"], "policy-denied", "{refused}");
    // The delegate that is left may only read. Whoever asks for work now is told that nobody here
    // carries it out, and not that somebody declined.
    let unclaimed = organization.request(space, work);
    until("the requester learns that nobody here can claim", || {
        let explained = organization.operation(
            "explain",
            &json!({"target": {"kind": "request", "id": unclaimed}, "diagram": false}),
        );
        explained["denials"]
            .to_string()
            .contains("capability-absent")
    })
    .await;
    assert_eq!(
        curl.operation("message.read", &other, &json!({"message": task}))["status"],
        "completed"
    );
    until("members see the service that is left", || {
        let declared = organization.declared(space);
        declared.contains("Example model API") && !declared.contains(unnamed)
    })
    .await;
    let elsewhere = organization.space("another space of the same agent");
    join(&organization, &gateway, elsewhere).await;
    let errands = organization.thread(elsewhere, "errands");
    open(elsewhere);
    let errand = organization.send(elsewhere, errands, "Still served");
    let there = gateway.delegate(
        second,
        elsewhere,
        &[errands],
        &["read"],
        DurationMs::from_mins(30),
    );
    organization.change(
        "space.remove",
        &json!({"space": space, "principal": principal}),
    );
    let removed = tokio::time::Instant::now();
    until("a removed gateway serves nobody", || {
        curl.operation("message.read", &other, &json!({"message": task}))["status"] != "completed"
    })
    .await;
    assert!(removed.elapsed() < BOUND);
    assert_ne!(
        curl.operation(
            "message.send",
            &other,
            &json!({
                "space": space, "thread": work, "text": "too late", "idempotency_key": request_id(),
            })
        )["status"],
        "completed"
    );
    until(
        "the gateway takes the removed space's credentials away",
        || {
            gateway.call("gateway.status", &json!({}))["delegates"] == json!([second])
                && curl.operation("message.read", &other, &json!({"message": task}))["outcome"]
                    == "policy-denied"
        },
    )
    .await;
    until("the agent goes on in its other space", || {
        curl.operation("message.read", &there, &json!({"message": errand}))["status"] == "completed"
    })
    .await;

    // The gateway leaves when its operator says so, and again after it was let in again.
    leave(&gateway, elsewhere).await;
    join(&organization, &gateway, elsewhere).await;
    leave(&gateway, elsewhere).await;
    gateway.stop().await;
    let log = std::fs::read(gateway.dir.path().join("gateway.stderr")).unwrap();
    assert!(
        !log.windows(URL_MARKER.len())
            .any(|w| w == URL_MARKER.as_bytes())
    );
    evidence.passed();
}

/// §13.5, §17.4 (R1): somebody who can send a header and a body, and nothing else, leaves a message
/// in a drop box that the gateway serves for its creator. The device that approves the links runs as
/// a machine of its own, which takes Linux.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_only_client_leaves_a_message_in_a_drop_box_of_the_gateway() {
    let ca = rtk_testkit::TestCa::new();
    let organization = Organization::start().await;
    let mut gateway = GatewayService::new(&organization.connection(), &ca).await;
    let evidence = gateway.evidence_case(
        "a_header_only_client_leaves_a_message_in_a_drop_box_of_the_gateway",
        &["reach.r1"],
    );
    gateway.ask("declare", &[OPERATOR, INFRASTRUCTURE]).unwrap();
    let principal = enroll(&organization, &gateway);
    gateway.start().await;
    let space = organization.space("suggestions");
    join(&organization, &gateway, space).await;

    // No default role holds the right to create L3 links; the owner gives it by a role.
    let role = organization.reply(
        "role.create",
        &json!({
            "space": space, "role": "gateway-publisher", "if_generation": 0,
            "rights": ["link:create:L3"], "constraints": [],
            "holders": [organization.rtk(&["up"])["principal"]], "parents": [],
            "expires": null, "reason": "links served by our gateway", "stop": [],
        }),
    );
    assert_eq!(role["outcome"], "durably-queued", "{role}");
    let expiry =
        rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_mins(50));
    let request = json!({
        "space": space, "level": "L3", "verb": "post", "mode": "repeatable", "messages": [],
        "expiry": expiry, "rights": [], "uses": 2, "gateway": principal,
        "gateway_endpoint": {
            "origin": gateway.origin, "operator": OPERATOR, "infrastructure": INFRASTRUCTURE,
            "host_independent": true,
        },
    });
    // Said while this computer still holds the controller keys, which go to the phone next.
    organization.operation(
        "consent.publish-derivatives",
        &json!({"space": space, "value": "allow"}),
    );
    let place = tempfile::tempdir().unwrap();
    let phone = deciding_device(&organization, &place.path().join("phone"));
    let created = &approved_link(&organization, &phone, &request).await;
    let link = created["link"].clone();
    let url = created["share_url"].as_str().unwrap();
    let path = url.strip_prefix(gateway.origin.as_str()).unwrap();
    let authorization = created["authorization"].as_str().unwrap();
    // Publish one message for both retrieval modes, using the same operator
    // handoff as the drop box. The agent receives only each URL and header.
    let thread = organization.thread(space, "bulletins");
    let source = organization.send(space, thread, "The archive opens tomorrow");
    let mut views = Vec::new();
    for mode in ["repeatable", "once"] {
        let mut view = request.clone();
        view["verb"] = json!("view");
        view["mode"] = json!(mode);
        view["uses"] = Value::Null;
        view["messages"] = json!([source]);
        let created = approved_link(&organization, &phone, &view).await;
        assert_eq!(created["mode"], mode);
        views.push(created);
    }
    gateway.stop().await;
    for view in &views {
        gateway.add_link(view);
    }
    gateway.add_link(created);
    gateway.start().await;

    let curl = Curl::new(&gateway, &ca);
    for view in &views {
        let url = view["share_url"].as_str().unwrap();
        let path = url.strip_prefix(gateway.origin.as_str()).unwrap();
        let header = view["authorization"].as_str().unwrap();
        let once = view["mode"] == "once";
        assert!(!curl.get(path).1.contains("The archive opens tomorrow"));
        let fetch = || {
            let (status, body, guide) = curl.run_with(path, Some(header), once.then_some(""), None);
            if once {
                assert!(guide.is_empty());
            } else {
                assert!(guide.contains("L3 view repeatable") && guide.contains("Authorization"));
            }
            (status, body)
        };
        let (status, body) = fetch();
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("The archive opens tomorrow"));
        let again = fetch();
        if once {
            assert_eq!(again.0, 404);
            assert!(!again.1.contains("The archive opens tomorrow"));
        } else {
            assert_eq!(again, (status, body));
        }
    }
    // §13.8: the creator reads where the readers were, and these read from this machine.
    for view in &views {
        let explained = organization.operation(
            "explain",
            &json!({"target": {"kind": "link", "id": view["link"]}, "diagram": false}),
        );
        assert_eq!(
            explained["registration"]["coarse_ip_classes"],
            json!(["private"]),
            "{explained}"
        );
    }
    // Without the credential, or with another, there is no drop box here.
    let wrong = format!("Bearer {}", "A".repeat(22));
    for bearer in [None, Some(wrong.as_str())] {
        assert_eq!(curl.deposit(path, bearer, "let me in", None).0, 404);
    }
    assert_eq!(curl.deposit(path, Some(authorization), "", None).0, 400);
    // A lookup can end before the gateway gets the broker's signed receipt, even
    // on a replay. Only a pending answer with the same key invites another POST.
    let deposit = async |text: &str, key: Option<&str>, redemption: u32| {
        let mut key = key.map(str::to_owned);
        until("the gateway returns the deposit receipt", || {
            let (status, body) = curl.deposit(path, Some(authorization), text, key.as_deref());
            assert!(matches!(status, 200 | 202), "{status}: {body}");
            let reply: Value = serde_json::from_str(&body).unwrap();
            if status == 200 {
                assert_eq!(
                    reply,
                    json!({"status": "accepted", "redemption": redemption})
                );
                return true;
            }
            assert_eq!(reply["status"], "pending");
            let returned = reply["idempotency_key"].as_str().unwrap();
            assert!(!returned.is_empty());
            if let Some(original) = &key {
                assert_eq!(original, returned);
            } else {
                key = Some(returned.to_owned());
            }
            false
        })
        .await;
    };
    deposit("a first suggestion", Some("one"), 1).await;
    // A client that lost the answer asks again, and leaves nothing twice.
    deposit("a first suggestion", Some("one"), 1).await;
    deposit("a second suggestion", None, 2).await;
    let mut left = Vec::new();
    until("both suggestions are in the space", || {
        left = organization
            .found(space, "suggestion")
            .into_iter()
            .filter(|message| message["kind"] == "external")
            .collect();
        assert!(left.len() <= 2, "{left:?}");
        left.len() == 2
    })
    .await;
    for expected in ["a first suggestion", "a second suggestion"] {
        assert!(
            left.iter()
                .any(|message| message["text"].as_str().unwrap().ends_with(expected)),
            "{left:?}"
        );
    }
    let target = json!({"kind": "link", "id": link});
    let explained = organization.operation("explain", &json!({"target": target, "diagram": false}));
    assert_eq!(explained["registration"]["redemptions"], 2, "{explained}");
    // Its quota is used.
    let third = curl.deposit(path, Some(authorization), "one too many", None);
    assert_eq!(third.0, 404);
    gateway.stop().await;
    evidence.passed();
}

/// Leave `space`: another member has to carry it out, and then it is done.
async fn leave(gateway: &GatewayService, space: SpaceId) {
    let input = json!({"space": space}).to_string();
    let asked = gateway.ask("call", &["space.leave", &input]);
    assert_eq!(asked.unwrap_err().0, "leave-pending");
    until("the gateway has left", || {
        let asked = gateway.ask("call", &["space.leave", &input]);
        if let Err((outcome, reason)) = &asked {
            assert_eq!(outcome, "leave-pending", "{reason}");
        }
        asked.is_ok()
    })
    .await;
}

/// What the R1 contract asks of a delegate that can only send a header and a `POST` (§17.4).
async fn exercise(
    organization: &Organization,
    curl: &Curl,
    authorization: &str,
    (space, work, private): (SpaceId, ThreadId, ThreadId),
    (task, hidden): (&Value, &Value),
) {
    let (status, page) = curl.get("/");
    assert_eq!(status, 200);
    assert!(page.contains(OPERATOR) && page.contains(INFRASTRUCTURE));
    assert!(page.contains("operator holds the secret values"));
    assert!(page.contains("External tools remain X0"));

    // Read by REST and MCP, and only this thread.
    until("the delegate reads its thread", || {
        curl.operation("message.read", authorization, &json!({"message": task}))["status"]
            == "completed"
    })
    .await;
    let read = curl.tool("message_read", authorization, &json!({"message": task}));
    assert_eq!(
        read["result"]["text"], "Please summarise the release",
        "{read}"
    );
    let outside = curl.operation("message.read", authorization, &json!({"message": hidden}));
    assert_eq!(outside["outcome"], "not-found");
    let page = json!({"page": {"space": space, "cursor": null, "limit": 50},
                      "mentioned": false, "replied_to": false, "wait": 0});
    let inbox = curl.operation("inbox", authorization, &page);
    let texts: Vec<_> = inbox["result"]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|message| message["text"].as_str())
        .collect();
    assert!(texts.contains(&"Please summarise the release"), "{inbox}");
    assert_eq!(
        texts.len(),
        1,
        "one thread, and only what its author opened: {inbox}"
    );

    // The tool delivered only the beginning of a successful POST response.
    // Keep the request key even though there is no usable receipt.
    let post =
        json!({"space":space,"thread":work,"text":"Starting now","idempotency_key":request_id()});
    let (status, mut cut) = curl.post("/v1/operations/message.send", authorization, &post);
    assert_eq!(status, 200);
    cut.truncate(12);
    assert!(serde_json::from_str::<Value>(&cut).is_err());
    until("the first post arrived despite the lost receipt", || {
        organization.said(space, work, "Starting now") == 1
    })
    .await;
    let receipt = curl.operation("message.send", authorization, &post);
    assert_eq!(receipt["status"], "completed", "{receipt}");
    assert_eq!(
        receipt["result"]["idempotency_key"],
        post["idempotency_key"]
    );

    // Reply, once however often it is sent; no other thread takes it.
    let reply = json!({"space": space, "thread": null, "text": "On it", "reply_to": task,
                       "idempotency_key": request_id()});
    let first = curl.operation("message.send", authorization, &reply);
    assert_eq!(first["status"], "completed", "{first}");
    assert_eq!(curl.operation("message.send", authorization, &reply), first);
    let astray = json!({"space": space, "thread": private, "text": "On it",
                        "idempotency_key": request_id()});
    assert_eq!(
        curl.operation("message.send", authorization, &astray)["outcome"],
        "not-found"
    );
    until("members read the reply", || {
        organization.said(space, work, "On it") == 1
    })
    .await;

    // A stream delivers what arrives while it is open.
    let watch = json!({"page": {"space": space, "cursor": null, "limit": 50},
                       "mentioned": false, "replied_to": false, "wait": 20_000});
    let (status, events) = curl.post("/v1/operations/inbox.watch", authorization, &watch);
    assert_eq!(status, 200);
    assert!(events.contains("event: response") && events.contains("event: end"));

    // Take a request, return its result, and be told what this class cannot do.
    let request = organization.request(space, work);
    until("the delegate claims the request", || {
        let claim = curl.operation(
            "claim",
            authorization,
            &json!({"space": space, "request": request, "generation": null, "lease": 60_000}),
        );
        if claim["status"] != "completed" {
            eprintln!("not claimed yet: {claim}");
        }
        claim["status"] == "completed"
    })
    .await;
    // SC-3/X0 refuses before looking up a handle. This is a build limit,
    // and cannot qualify as the successful R1 secret use in §17.4.
    let refused = curl.operation("secret.use", authorization, &json!({
        "space":space, "request":request, "handle":rtk_types::SecretHandleId::from_bytes(rand_id()),
        "use_name":"bound:fixture:read", "args":{},
        "deadline":rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_mins(1))
    }));
    assert_eq!(refused["outcome"], "unsupported-for-recipient", "{refused}");
    let result = curl.operation(
        "result",
        authorization,
        &json!({"space": space, "generation": 1,
                "result": {"request": request, "status": "completed",
                           "output": {"summary": "All good"}}}),
    );
    assert_eq!(result["status"], "completed", "{result}");
    until("the requester has the result", || {
        let read = organization.request_state(space, &request);
        read["result"]["message"]["content"]["output"]["value"] == json!({"summary": "All good"})
    })
    .await;
    let beyond = curl.operation(
        "space.list",
        authorization,
        &json!({"space": null, "cursor": null, "limit": 5}),
    );
    assert_eq!(beyond["outcome"], "unsupported-for-reach-class");

    assert_eq!(organization.said(space, work, "Starting now"), 1);
    assert_eq!(organization.said(space, work, "On it"), 1);
    // Check that the misplaced query value stays out of the reply and service log.
    let (status, body) = curl.get(&format!("/v1/operations/inbox?token={URL_MARKER}"));
    assert_eq!(status, 400);
    assert!(!body.contains(URL_MARKER));
    let denial: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(denial["outcome"], "policy-denied");
    assert_eq!(denial["reason"], "credential-in-url");
}

/// Ask to join `space` and wait for the end of it; returns whether the gateway was admitted.
async fn ask_to_join(gateway: &GatewayService, space: SpaceId) -> bool {
    let request = request_to_join(gateway, space, "").await;
    let mut progress = Value::Null;
    until("the join ends", || {
        progress =
            gateway.call("request.get", &json!({"space": space, "request": request}))["status"]
                .take();
        progress["accepted"] == true || progress["outcome"] != Value::Null
    })
    .await;
    progress["accepted"] == true
}

/// §3.4 path 4, §13.6: a gateway on the host's side is kept out of a space whose content the host
/// must not read. The same gateway is let in from infrastructure of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_operated_gateway_is_kept_out_of_a_host_confidential_space() {
    let ca = rtk_testkit::TestCa::new();
    let organization = Organization::start().await;
    let mut gateway = GatewayService::new(&organization.connection(), &ca).await;
    // The gateway's operator is its own, but it runs on the infrastructure the broker names.
    gateway
        .ask("declare", &[OPERATOR, Organization::INFRASTRUCTURE])
        .unwrap();
    let principal = enroll(&organization, &gateway);
    gateway.start().await;
    let undecided = organization.space("decides later");
    let asked = request_to_join(&gateway, undecided, "").await;
    let asked = json!({"space": undecided, "request": asked});
    // Such a space takes a request by hand only after a comparison of codes, so a rule admits.
    let space = organization.host_confidential_space("host must not read");
    organization.admit_members_by_rule(space);
    assert!(!ask_to_join(&gateway, space).await);
    let told = organization.label_text(space);
    assert!(!told.contains(&format!("gateway {OPERATOR}")), "{told}");
    gateway.stop().await;

    gateway.ask("declare", &[OPERATOR, INFRASTRUCTURE]).unwrap();
    gateway.start().await;
    // What the first request said about this gateway is no longer so.
    let ended = &gateway.call("request.get", &asked)["status"];
    assert_eq!(ended["outcome"], "not-admitted", "{ended}");
    assert!(ask_to_join(&gateway, space).await);
    let member = principal.to_string();
    until("members see the gateway", || {
        organization.declared(space).contains(&member)
    })
    .await;
    gateway.stop().await;

    // Its operator moves it to the host's side: it leaves by itself.
    gateway
        .ask("declare", &[OPERATOR, Organization::INFRASTRUCTURE])
        .unwrap();
    gateway.start().await;
    until("the moved gateway has left", || {
        !organization.declared(space).contains(&member)
    })
    .await;
    gateway.stop().await;
}
