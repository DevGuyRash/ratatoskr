//! Journeys a person finishes with the shipped `rtk` and `rtkd` (PRD §4.3, §4.6, §7.7, §9.4): a
//! human confirms a growth of a `team` space and sends again; a member reports a message to the
//! declared moderator, who reads it, also after it burned; the members of a space go on in a new
//! one without the member whose own signatures contradicted it, and with whom they decide where
//! nothing proves who lied; and a person accepts what a restored broker lost.
#![cfg(unix)]
mod support;
#[path = "../../rtkd-core/tests/support/governance.rs"]
mod team;

use rtk_crypto::SigningKey;
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, Payload, Signed};
use rtk_types::{MessageRef, Outcome, PrincipalId, SpaceId};
use rtkd_core::endpoint::EndpointRuntime;
use serde_json::{Value, json};
use std::path::PathBuf;
use support::Daemon;
use team::{Fixture, WAIT};

/// A member's daemon, and the device its human confirms on.
struct Member {
    daemon: Daemon,
    principal: PrincipalId,
    device: rtk_types::DeviceId,
    key: SigningKey,
}

impl Member {
    async fn start(state: tempfile::TempDir, key: SigningKey, broker: &str) -> Self {
        let daemon = resume(state).await;
        let up = daemon.rtk(&["up", "--broker", broker]).await;
        Self {
            principal: id(&up["principal"]),
            device: id(&up["device"]),
            daemon,
            key,
        }
    }
    /// The result of `rtk <words> --args <arguments>`, which has to complete.
    async fn done(&self, words: &[&str], arguments: Value) -> Value {
        self.daemon.done(words, arguments).await
    }
    /// The outcome `rtk` reports, and the proposal it names.
    async fn told(&self, words: &[&str], arguments: Value) -> (Outcome, Value, String) {
        let reply = self.daemon.reply(words, arguments).await;
        assert_eq!(reply["status"], "reported", "{words:?}: {reply}");
        (
            id(&reply["outcome"]),
            reply["proposal_id"].clone(),
            reply["reason"].as_str().unwrap_or_default().to_owned(),
        )
    }
    async fn queued(&self, words: &[&str], arguments: Value) {
        assert_eq!(
            self.told(words, arguments).await.0,
            Outcome::DurablyQueued,
            "{words:?}"
        );
    }
    /// The human reads what `rtk proposal get` prints and confirms it on their other device, which
    /// completes what was asked. Returns what was shown.
    async fn confirm(&self, proposal: &Value) -> String {
        let (shown, reply) = self.decide(proposal).await;
        assert_eq!(reply["status"], "completed", "{reply}");
        shown
    }
    /// The human takes the loss of the broker's record of this device as it is.
    async fn accept_device_loss(&self) {
        let step = json!({ "step": "acknowledge-regression" });
        let (outcome, proposal, _) = self.told(&["space", "recover"], step).await;
        assert_eq!(outcome, Outcome::CeremonyRequired);
        let (shown, reply) = self.decide(&proposal).await;
        assert!(shown.contains("The broker was restored"), "{shown}");
        assert_eq!(reply["outcome"], "durably-queued", "{reply}");
    }
    /// What the human was shown of `proposal`, and the answer to their confirmation.
    async fn decide(&self, proposal: &Value) -> (String, Value) {
        let arguments = json!({ "proposal": proposal }).to_string();
        let (status, shown) = self
            .daemon
            .cli_human(&["proposal", "get", "--args", &arguments])
            .await;
        assert!(status.success(), "{shown}");
        let view = self
            .done(&["proposal", "get"], json!({ "proposal": proposal }))
            .await;
        let held: rtk_api::dto::Rce<rtk_proto::Proposal> =
            serde_json::from_value(view["proposal"].clone()).unwrap();
        let rendered = rtk_sdk::render_proposal(&held.decode().unwrap()).unwrap();
        assert!(
            shown.starts_with(&rendered.text),
            "`rtk` shows the decision in the words that are signed: {shown}"
        );
        let confirmation = Signed::sign(
            CeremonyConfirmation {
                proposal: rendered.proposal.id,
                class: rendered.proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered: rendered.digest,
                channel: CeremonyChannel::SeparateDevice,
                device: self.device,
                confirmed_at: rtk_env::Clock::now(&rtk_env::SystemClock),
            },
            &self.key,
        )
        .unwrap();
        let reply = self
            .daemon
            .reply(
                &["confirm"],
                json!({
                    "proposal": proposal,
                    "confirmation": rtk_api::dto::Rce::new(&confirmation).unwrap(),
                }),
            )
            .await;
        (rendered.text, reply)
    }
    async fn send(&self, space: SpaceId, text: &str) -> Value {
        self.daemon
            .reply(
                &["send"],
                json!({
                    "space": space,
                    "text": text,
                    "idempotency_key": rtk_types::RequestId::from_bytes(
                        rtk_crypto::sha256(text.as_bytes())[..16].try_into().unwrap(),
                    ),
                }),
            )
            .await
    }
    async fn say(&self, space: SpaceId, text: &str) {
        let reply = self.send(space, text).await;
        let taken = reply["status"] == "completed" || reply["outcome"] == "durably-queued";
        assert!(taken, "{text}: {reply}");
    }
    /// Wait until this member finds `text` in `space`.
    async fn hears(&self, space: SpaceId, text: &str) -> MessageRef {
        let mut found = None;
        team::until(async || {
            let page = self
                .done(
                    &["message", "search"],
                    json!({ "space": space, "query": text, "page": { "space": space, "limit": 4 } }),
                )
                .await;
            found = page["items"]
                .as_array()
                .unwrap()
                .first()
                .map(|item| serde_json::from_value(item["message"].clone()).unwrap());
            found.is_some()
        })
        .await;
        found.unwrap()
    }
}
impl Daemon {
    /// `rtk --json <words> --args <arguments>`: the reply in its envelope.
    async fn reply(&self, words: &[&str], arguments: Value) -> Value {
        let arguments = arguments.to_string();
        let (_, value) = self
            .cli(&[words, &["--args", &arguments]].concat(), None)
            .await;
        value["reply"].clone()
    }
    async fn done(&self, words: &[&str], arguments: Value) -> Value {
        let reply = self.reply(words, arguments).await;
        assert_eq!(reply["status"], "completed", "{words:?}: {reply}");
        reply["result"].clone()
    }
    async fn rtk(&self, words: &[&str]) -> Value {
        let (_, value) = self.cli(words, None).await;
        assert_eq!(value["reply"]["status"], "completed", "{words:?}: {value}");
        value["reply"]["result"].clone()
    }
}
/// The daemon on `state`. The runtime that prepared it may take a moment to let go of its keys.
async fn resume(state: tempfile::TempDir) -> Daemon {
    drop(team::keys(state.path()).await);
    Daemon::resume(state).await
}
fn id<T: serde::de::DeserializeOwned>(value: &Value) -> T {
    serde_json::from_value(value.clone()).unwrap_or_else(|error| panic!("{error}: {value}"))
}

/// Mallory's endpoint, driven by a client that does not keep to the protocol: it signs two
/// checkpoints of one epoch that cannot both be true. They are about a position nobody has read: a
/// member that can disprove the first alone stops there, and never reads the one that convicts.
async fn equivocate(state: PathBuf, key: &SigningKey, broker: &str, space: SpaceId) {
    let runtime = team::open_runtime(&state).await;
    runtime.start_remote_broker(broker).await.unwrap();
    let endpoint = runtime.endpoint();
    let mut first = endpoint.chain_checkpoint(space).await.unwrap().statement;
    first.position = rtk_types::Seq(1_000_000);
    let mut lie = first.clone();
    lie.epoch_authenticator[0] ^= 1;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let client = runtime.sequencer().await.unwrap();
    for checkpoint in [first, lie] {
        let id = endpoint
            .send(rtk_sdk::Compose::new(
                space,
                thread,
                Payload::Checkpoint(Signed::sign(checkpoint, key).unwrap()),
            ))
            .await
            .unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
    }
    stop(runtime).await;
}
async fn stop(runtime: EndpointRuntime) {
    if let Ok(client) = runtime.sequencer().await {
        client.stop().await.unwrap();
    }
    runtime.stop_monitoring().await;
}

/// The daemons of a fixture's three members, once the first has admitted the third, too. The
/// fixture's own runtimes stop first.
async fn daemons(f: &mut Fixture) -> [Member; 3] {
    let [admin, other, newcomer] = f.members.as_slice() else {
        panic!("three members");
    };
    team::admit(admin, newcomer, other, f.space).await;
    for member in f.members.drain(..) {
        stop(std::sync::Arc::into_inner(member).expect("nothing else holds the runtime")).await;
    }
    let mut starting = Vec::new();
    for (state, key) in f.dirs.drain(..).zip(f.devices.clone()) {
        starting.push(Member::start(state, key, &f.address).await);
    }
    <[Member; 3]>::try_from(starting).ok().unwrap()
}
/// `proposer` proposes to go on, `other` agrees, and each takes the other's texts over. Returns
/// the new space and what the other's human was shown.
async fn go_on(proposer: &Member, other: &Member, mut propose: Value) -> (SpaceId, String) {
    let recover = ["space", "recover"];
    propose["step"] = json!("propose");
    let proposed = proposer.done(&recover, propose).await;
    let next: SpaceId = id(&proposed["space"]);
    assert_eq!(proposed["handovers"].as_array().unwrap().len(), 1);
    assert_eq!(proposed["handovers"][0]["to"], json!(other.principal));
    let answer = json!({
        "step": "answer", "invitation": proposed["handovers"][0]["text"],
    });
    let (outcome, proposal, _) = other.told(&recover, answer.clone()).await;
    assert_eq!(outcome, Outcome::CeremonyRequired);
    let shown = other.confirm(&proposal).await;
    assert!(shown.contains(&next.to_string()), "{shown}");
    assert!(
        shown.contains(&format!(
            "Principal {} creates the new space",
            proposer.principal
        )),
        "{shown}"
    );
    let answered = other.done(&recover, answer).await;
    let complete = json!({
        "step": "complete", "space": next, "answers": [answered["handovers"][0]["text"]],
    });
    let (outcome, _, _) = proposer.told(&recover, complete.clone()).await;
    assert_eq!(
        outcome,
        Outcome::CeremonyRequired,
        "the proposer's own human decides, too"
    );
    proposer.confirm(&proposed["proposal"]).await;
    let completed = proposer.done(&recover, complete).await;
    let welcome = &completed["handovers"][0]["text"];
    let joined = other
        .done(&recover, json!({ "step": "join", "welcome": welcome }))
        .await;
    assert_eq!(joined["space"], json!(next));
    (next, shown)
}

/// Mallory's endpoint, driven by a client that does not keep to the protocol: it signs a digest of
/// the space's state that nobody else holds.
async fn anchor_falsely(state: PathBuf, broker: &str, space: SpaceId) {
    let runtime = team::open_runtime(&state).await;
    runtime.start_remote_broker(broker).await.unwrap();
    let endpoint = runtime.endpoint();
    let roles = endpoint.managed_policy(space).await.unwrap().roles;
    let forged = roles.values().next().expect("a role").clone();
    let mut lie = rtk_sdk::FalseState::default();
    lie.roles.insert("forged".to_owned(), forged);
    endpoint.falsify_state(space, lie).await.unwrap();
    let body = endpoint.false_anchor(space).await.unwrap();
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let id = endpoint
        .send(rtk_sdk::Compose::new(
            space,
            thread,
            Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.state-anchor/1".into(),
                body,
            }),
        ))
        .await
        .unwrap();
    let client = runtime.sequencer().await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    stop(runtime).await;
}

/// PRD §7.7: one member's false statement about the space's state stops everybody, and proves
/// nobody's fault. The others still go on, with whom they decide.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honest_members_go_on_after_a_false_anchor() {
    let mut f = Fixture::with_humans(3, &[]).await;
    let [alice, bob, mut mallory] = daemons(&mut f).await;
    let (space, broker) = (f.space, f.address.clone());
    alice
        .queued(
            &["role", "create"],
            json!({
                "space": space, "role": "greeter", "if_generation": 0, "rights": ["react"],
                "constraints": [], "holders": [bob.principal], "parents": [], "expires": null,
                "reason": "for new members", "stop": [],
            }),
        )
        .await;
    alice.say(space, "everybody is here").await;
    let agreed = bob.hears(space, "everybody is here").await;
    mallory.hears(space, "everybody is here").await;
    drop(mallory.daemon.process.take());
    let state = mallory.daemon.state.path().to_owned();
    anchor_falsely(state, &broker, space).await;
    for member in [&alice, &bob] {
        let mut status = Value::Null;
        team::until(async || {
            status = member
                .done(&["space", "recovery"], json!({ "space": space }))
                .await;
            !status["contradiction"].is_null()
        })
        .await;
        let found = &status["contradiction"];
        assert_eq!(found["fault"]["party"], "unattributed", "{status}");
        assert_eq!(found["disputed_with"], json!([mallory.principal]));
    }
    // Nobody is left out by default for what proves nothing.
    let (outcome, _, reason) = alice
        .told(
            &["space", "recover"],
            json!({ "step": "propose", "space": space }),
        )
        .await;
    assert_eq!(outcome, Outcome::PolicyDenied);
    assert!(reason.contains("`members`"), "{reason}");
    let propose = json!({
        "space": space, "members": [alice.principal, bob.principal], "carry": [agreed],
    });
    let (next, shown) = go_on(&alice, &bob, propose).await;
    assert!(shown.contains("does not show who conflicted"), "{shown}");
    assert!(shown.contains(&mallory.principal.to_string()), "{shown}");
    alice.say(next, "we go on here").await;
    bob.hears(next, "we go on here").await;
    bob.say(next, "so we do").await;
    alice.hears(next, "so we do").await;
    let status = bob
        .done(&["space", "recovery"], json!({ "space": next }))
        .await;
    assert_eq!(status["recovered_from"]["excluded"], json!([]));
    assert_eq!(status["recovered_from"]["carried"], json!([agreed]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_confirm_growth_report_abuse_and_leave_a_contradicted_space() {
    // Alice, an agent, administers a team space with Bob, a human, and has just admitted Mallory.
    let mut f = Fixture::with_humans(3, &[1]).await;
    let config = f.dirs[1].path().join("daemon.toml");
    let previous = std::fs::read_to_string(&config).unwrap_or_default();
    std::fs::write(
        config,
        format!("propose_after_contradiction = true\n{previous}"),
    )
    .unwrap();
    let [alice, bob, mut mallory] = daemons(&mut f).await;
    let (space, broker) = (f.space, f.address.clone());

    // ── A growth somebody else made ──
    let mut held = Value::Null;
    team::until(async || {
        // Each text is its own message: one sent before Bob's device saw the growth went out.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        held = bob.send(space, &format!("is anybody new here? {n}")).await;
        held["outcome"] == "ceremony-required"
    })
    .await;
    let shown = bob.confirm(&held["proposal_id"]).await;
    assert!(shown.contains(&mallory.principal.to_string()), "{shown}");
    bob.say(space, "welcome, whoever you are").await;
    mallory.hears(space, "welcome, whoever you are").await;

    // ── A report ──
    // Nobody receives reports, and the label says so.
    let label = alice
        .done(&["space", "get"], json!({ "space": space }))
        .await["label_text"]
        .clone();
    assert!(
        label
            .as_str()
            .unwrap()
            .contains("reporting disabled; deniability kept"),
        "{label}"
    );
    mallory.say(space, "an ordinary remark").await;
    mallory.say(space, "something abusive").await;
    mallory.say(space, "something worse").await;
    mallory.say(space, "a threat").await;
    let remark = alice.hears(space, "an ordinary remark").await;
    let abuse = alice.hears(space, "something abusive").await;
    let worse = alice.hears(space, "something worse").await;
    let report = json!({
        "messages": [abuse], "context": [remark],
        "moderator": bob.principal, "reason": "they insult people",
    });
    assert_eq!(
        alice.told(&["report"], report.clone()).await.0,
        Outcome::PolicyDenied
    );
    let declare = json!({ "space": space, "moderator": bob.principal });
    assert_eq!(
        alice.told(&["report", "declare"], declare.clone()).await.0,
        Outcome::NotFound,
        "Bob made no offer yet"
    );
    let day = 24 * 60 * 60 * 1000u64;
    let expires = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_days(30));
    bob.queued(
        &["report", "offer"],
        json!({ "space": space, "retention": 7 * day, "expires": expires, "onward_policy": "only to the appeals panel" }),
    )
    .await;
    team::until(async || {
        alice
            .daemon
            .reply(&["report", "declare"], declare.clone())
            .await["outcome"]
            == "durably-queued"
    })
    .await;
    for member in [&alice, &bob, &mallory] {
        team::until(async || {
            member
                .done(&["report", "recipients"], json!({ "space": space }))
                .await["moderator"]["principal"]
                == json!(bob.principal)
        })
        .await;
        let label = member
            .done(&["space", "get"], json!({ "space": space }))
            .await["label_text"]
            .clone();
        assert!(
            label
                .as_str()
                .unwrap()
                .contains(&format!("Members can report messages to {}", bob.principal)),
            "{label}"
        );
        assert!(
            label
                .as_str()
                .unwrap()
                .contains("only to the appeals panel")
        );
        assert_eq!(
            member
                .done(&["report", "recipients"], json!({ "space": space }))
                .await["moderator"]["onward_policy"],
            "only to the appeals panel"
        );
        for warning in [
            "non-deniable to the moderator",
            "cannot reverse",
            "accountability only",
        ] {
            assert!(label.as_str().unwrap().contains(warning), "{label}");
        }
    }
    let sent = alice.done(&["report"], report).await;
    let report: MessageRef = id(&sent["message"]);
    let mut received = Value::Null;
    team::until(async || {
        received = bob
            .done(&["report", "list"], json!({ "space": space, "limit": 8 }))
            .await;
        received["items"].as_array().unwrap().len() == 1
    })
    .await;
    assert_eq!(received["items"][0]["report"], json!(report));
    assert_eq!(received["items"][0]["reporter"], json!(alice.principal));
    let read = bob
        .done(&["report", "read"], json!({ "message": report }))
        .await;
    assert_eq!(read["reason"], "they insult people");
    for (at, (message, text, context)) in [
        (abuse, "something abusive", false),
        (remark, "an ordinary remark", true),
    ]
    .into_iter()
    .enumerate()
    {
        let item = &read["messages"][at];
        assert_eq!(item["message"], json!(message), "{read}");
        assert_eq!(item["verified"], true);
        assert_eq!(item["context"], context);
        assert_eq!(item["sender_device"], json!(mallory.device));
        assert_eq!(item["content"]["author"], json!(mallory.principal));
        assert_eq!(item["content"]["text"], text);
    }

    // An acknowledgment can be the last one. No receipt leaves before the choice.
    let sent = mallory.daemon.reply(&["send"], json!({
        "space":space, "text":"vanishing insult",
        "idempotency_key":rtk_types::RequestId::from_bytes([218;16]),
        "retention":rtk_types::RetentionClass::new(rtk_types::DurationMs::ZERO, Some(rtk_types::DurationMs::from_days(1))),
        "burn":{"triggers":["after-ack"]}
    })).await;
    assert!(
        sent["status"] == "completed" || sent["outcome"] == "durably-queued",
        "{sent}"
    );
    let fleeting = alice.hears(space, "vanishing insult").await;
    bob.hears(space, "vanishing insult").await;
    bob.queued(
        &["ack"],
        json!({"message":fleeting, "preserve_for_report":false}),
    )
    .await;
    let (outcome, _, reason) = alice.told(&["ack"], json!({"message":fleeting})).await;
    assert_eq!(outcome, Outcome::Malformed);
    assert!(reason.contains("preserve_for_report"), "{reason}");
    alice
        .done(&["message", "read"], json!({"message":fleeting}))
        .await;
    alice
        .queued(
            &["ack"],
            json!({"message":fleeting, "preserve_for_report":true}),
        )
        .await;
    team::until(async || {
        alice
            .daemon
            .reply(&["message", "read"], json!({"message":fleeting}))
            .await["outcome"]
            == "target-burned"
    })
    .await;
    mallory.say(space, "local insult").await;
    let local = alice.hears(space, "local insult").await;
    let (outcome, _, reason) = alice
        .told(&["burn-own-copy"], json!({"message":local}))
        .await;
    assert_eq!(outcome, Outcome::Malformed);
    assert!(reason.contains("preserve_for_report"), "{reason}");
    alice
        .done(
            &["burn-own-copy"],
            json!({"message":local,"preserve_for_report":true}),
        )
        .await;
    assert_eq!(
        alice
            .told(&["message", "read"], json!({"message":local}))
            .await
            .0,
        Outcome::TargetBurned
    );
    mallory
        .done(&["message", "read"], json!({"message":local}))
        .await;

    // Alice keeps a report of what Mallory is about to take back.
    let taken_back = json!({ "message": alice.hears(space, "a threat").await });
    let kept = alice
        .done(&["report", "preserve"], taken_back.clone())
        .await;
    assert_eq!(kept["message"], taken_back["message"]);
    mallory.done(&["burn"], taken_back.clone()).await;
    // Before Alice burns a message she could report, she is offered to keep that possible.
    alice
        .queued(
            &["role", "create"],
            json!({
                "space": space, "role": "cleaner", "if_generation": 0, "rights": ["burn"],
                "constraints": [], "holders": [alice.principal, mallory.principal], "parents": [], "expires": null,
                "reason": "cleaning up", "stop": [],
            }),
        )
        .await;
    let mut offered = (Outcome::PolicyDenied, Value::Null, String::new());
    team::until(async || {
        offered = alice.told(&["burn"], json!({ "message": worse })).await;
        offered.0 == Outcome::Malformed
    })
    .await;
    let (_, _, reason) = offered;
    assert!(reason.contains("preserve_for_report"), "{reason}");
    alice
        .done(&["message", "read"], json!({ "message": worse }))
        .await;
    alice
        .done(
            &["burn"],
            json!({ "message": worse, "preserve_for_report": true }),
        )
        .await;
    for burned in [&taken_back, &json!({ "message": worse })] {
        team::until(async || {
            alice
                .daemon
                .reply(&["message", "read"], burned.clone())
                .await["status"]
                == "reported"
        })
        .await;
    }
    let late = alice
        .done(
            &["report"],
            json!({
                "messages": [worse, taken_back["message"], fleeting, local], "moderator": bob.principal,
                "reason": "and then this",
            }),
        )
        .await;
    let late: MessageRef = id(&late["message"]);
    let mut read = Value::Null;
    team::until(async || {
        let reply = bob
            .daemon
            .reply(&["report", "read"], json!({ "message": late }))
            .await;
        read = reply["result"].clone();
        reply["status"] == "completed"
    })
    .await;
    assert_eq!(read["messages"][0]["content"]["text"], "something worse");
    assert_eq!(read["messages"][1]["content"]["text"], "a threat");

    assert_eq!(read["messages"][2]["content"]["text"], "vanishing insult");
    assert_eq!(read["messages"][3]["content"]["text"], "local insult");

    // Mallory may burn what others wrote, but not the report about them.
    let theirs = mallory.hears(space, "welcome, whoever you are").await;
    let burn = json!({ "message": theirs, "preserve_for_report": false });
    team::until(async || {
        mallory.daemon.reply(&["burn"], burn.clone()).await["status"] == "completed"
    })
    .await;
    assert_eq!(
        mallory.told(&["burn"], json!({ "message": late })).await.0,
        Outcome::PolicyDenied
    );

    // ── A contradiction ──
    bob.say(space, "the last thing everybody agreed on").await;
    let agreed = alice
        .hears(space, "the last thing everybody agreed on")
        .await;
    bob.hears(space, "the last thing everybody agreed on").await;
    drop(mallory.daemon.process.take());
    equivocate(
        mallory.daemon.state.path().to_owned(),
        &mallory.key,
        &broker,
        space,
    )
    .await;
    for member in [&alice, &bob] {
        let mut status = Value::Null;
        team::until(async || {
            status = member
                .done(&["space", "recovery"], json!({ "space": space }))
                .await;
            status["contradiction"]["fault"]["party"] == "member"
        })
        .await;
        let fault = &status["contradiction"]["fault"];
        assert_eq!(fault["party"], "member", "{status}");
        assert_eq!(fault["principal"], json!(mallory.principal));
        let view = member
            .done(&["space", "get"], json!({ "space": space }))
            .await;
        assert_eq!(view["verification"]["state"], "contradicted");
        assert_eq!(
            member.send(space, "is anybody there?").await["outcome"],
            "policy-denied"
        );
    }
    // Bob's human acknowledges it. The space stays stopped.
    let acknowledge = json!({ "step": "acknowledge-contradiction", "space": space });
    let (outcome, proposal, _) = bob.told(&["space", "recover"], acknowledge).await;
    assert_eq!(outcome, Outcome::CeremonyRequired);
    bob.confirm(&proposal).await;
    let status = bob
        .done(&["space", "recovery"], json!({ "space": space }))
        .await;
    // Bob's deployment prepares a plan at acknowledgment, but only an
    // explicit confirmation and agreements can create the replacement.
    let prepared = bob
        .done(
            &["space", "recover"],
            json!({"step":"propose","space":space}),
        )
        .await;
    let guidance = status["contradiction"]["guidance"].as_str().unwrap();
    assert!(
        guidance.contains(prepared["proposal"].as_str().unwrap()),
        "{guidance}"
    );
    assert_eq!(prepared["handovers"].as_array().unwrap().len(), 1);
    assert_eq!(prepared["handovers"][0]["to"], json!(alice.principal));
    assert!(!status["contradiction"]["acknowledged_at"].is_null());
    assert_eq!(
        bob.send(space, "and now?").await["outcome"],
        "policy-denied"
    );

    // Alice proposes to go on without Mallory, Bob agrees, and each takes the other's text over.
    let (next, shown) = go_on(&alice, &bob, json!({ "space": space, "carry": [agreed] })).await;
    assert!(shown.contains(&format!(
        "Principal {} stays out and can't be invited",
        mallory.principal
    )));
    alice.say(next, "we go on here").await;
    bob.hears(next, "we go on here").await;
    bob.say(next, "without them").await;
    alice.hears(next, "without them").await;
    for member in [&alice, &bob] {
        let status = member
            .done(&["space", "recovery"], json!({ "space": next }))
            .await;
        assert_eq!(status["contradiction"], Value::Null);
        assert_eq!(
            status["recovered_from"]["excluded"],
            json!([mallory.principal])
        );
        assert_eq!(status["recovered_from"]["carried"], json!([agreed]));
        assert_eq!(
            member.send(space, "nothing goes out here").await["outcome"],
            "policy-denied"
        );
    }
    assert_eq!(
        alice
            .told(
                &["space", "invite"],
                json!({
                    "space": next, "target": { "kind": "id", "principal": mallory.principal },
                }),
            )
            .await
            .0,
        Outcome::PolicyDenied,
        "the member the evidence names stays out"
    );
}

/// The broker behind the daemons, on an address that survives it.
struct Broker {
    directory: PathBuf,
    address: std::net::SocketAddr,
    running: Option<rtk_sdk::local_broker::LocalSequencer>,
}
impl Broker {
    fn copy_from(&self, source: &std::path::Path) {
        copy(source, &self.directory);
        let path = self.directory.join("broker.toml");
        let mut config: toml::Table =
            toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        config["state"]["dir"] = self.directory.to_str().unwrap().into();
        std::fs::write(path, toml::to_string(&config).unwrap()).unwrap();
    }

    async fn stop(&mut self) {
        self.running.take().unwrap().shutdown().await;
    }
    async fn start(&mut self) {
        let read = |name: &str| std::fs::read(self.directory.join(name)).unwrap();
        let tls = rtk_net::tls::TlsIdentity::from_pkcs8(
            vec![read("tls.der").into()],
            zeroize::Zeroizing::new(read("tls-key.der")),
        )
        .unwrap();
        let clock = std::sync::Arc::new(rtk_env::SystemClock);
        self.running = Some(
            rtk_sdk::local_broker::listen(&self.directory, &tls, None, clock, self.address)
                .await
                .unwrap(),
        );
    }
}
fn copy(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// PRD §4.6, §19: a broker comes back from an older backup. What this device holds is newer, so it
/// sends nothing until its human takes the loss as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_accepts_what_a_restored_broker_lost_and_work_goes_on() {
    let mut f = Fixture::with_humans(2, &[1]).await;
    let space = f.space;
    let address = f.address.clone();
    for member in f.members.drain(..) {
        stop(std::sync::Arc::into_inner(member).expect("nothing else holds the runtime")).await;
    }
    // The broker's own directory moves out of Alice's state, which her daemon takes over.
    let home = tempfile::tempdir().unwrap();
    let mut broker = Broker {
        directory: home.path().join("broker"),
        address: f.broker.local_addr(),
        running: None,
    };
    f.broker.shutdown().await;
    broker.copy_from(&f.dirs[0].path().join("broker"));
    broker.start().await;
    let key = f.devices[1].clone();
    let bob = Member::start(f.dirs.pop().unwrap(), key, &address).await;
    // The backup has Bob's own space as it stands. Only the team's loses something.
    let solo = bob.daemon.rtk(&["up", "--broker", &address]).await["solo"]["space"].clone();
    bob.say(id(&solo), "before the backup").await;
    bob.hears(id(&solo), "before the backup").await;
    broker.stop().await;
    let backup = home.path().join("backup");
    copy(&broker.directory, &backup);
    broker.start().await;
    bob.say(space, "what the broker is about to lose").await;
    bob.hears(space, "what the broker is about to lose").await;

    broker.stop().await;
    std::fs::remove_dir_all(&broker.directory).unwrap();
    copy(&backup, &broker.directory);
    broker.start().await;
    let mut status = Value::Null;
    let open = |status: &Value, scope: &str| {
        status["broker_regressions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|of| of["scope"] == scope && of["acknowledged_at"].is_null())
    };
    team::until(async || {
        status = bob
            .done(&["space", "recovery"], json!({ "space": space }))
            .await;
        open(&status, "space")
    })
    .await;
    // Nothing goes out in this space while the loss is open.
    bob.say(space, "is this thing on?").await;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    // Bob's human takes the loss as it is: of the space, and of the broker's record of the device
    // where that is short as well.
    while let Some(scope) = ["space", "device"]
        .into_iter()
        .find(|scope| open(&status, scope))
    {
        if scope == "space" {
            let step = json!({ "step": "acknowledge-regression", "space": space });
            let (outcome, proposal, _) = bob.told(&["space", "recover"], step).await;
            assert_eq!(outcome, Outcome::CeremonyRequired);
            let shown = bob.confirm(&proposal).await;
            assert!(shown.contains("The broker was restored"), "{shown}");
        } else {
            bob.accept_device_loss().await;
        }
        status = bob
            .done(&["space", "recovery"], json!({ "space": space }))
            .await;
    }
    // Other spaces go on.
    bob.say(id(&solo), "a note to myself").await;
    bob.hears(id(&solo), "a note to myself").await;
    // This one can't: what Bob sent in it waits, and it is not contradicted for that.
    let status = bob
        .done(&["space", "recovery"], json!({ "space": space }))
        .await;
    assert_eq!(status["contradiction"], Value::Null);
    let loss = &status["broker_regressions"][0];
    assert_eq!(loss["scope"], "space");
    assert!(
        loss["guidance"]
            .as_str()
            .unwrap()
            .contains("can't go on here"),
        "{status}"
    );

    // Alice was away and never had what was lost. What she sends takes its place, so the broker's
    // log is as long as before and another one. Bob's device compares the two before it goes on.
    let alice = Member::start(f.dirs.pop().unwrap(), f.devices[0].clone(), &address).await;
    alice.say(space, "what did I miss?").await;
    broker.stop().await;
    broker.start().await;
    let mut status = Value::Null;
    team::until(async || {
        status = bob
            .done(&["space", "recovery"], json!({ "space": space }))
            .await;
        !status["contradiction"].is_null()
    })
    .await;
    assert_eq!(
        status["contradiction"]["fault"]["party"], "broker",
        "{status}"
    );
    assert_eq!(
        bob.send(space, "never mind").await["outcome"],
        "policy-denied"
    );
    let (outcome, _, _) = bob
        .told(
            &["space", "recover"],
            json!({ "step": "propose", "space": space }),
        )
        .await;
    assert_eq!(outcome, Outcome::Fenced);
    broker.stop().await;
}

/// PRD §4.6, §18.5, §19: the last thing Bob's device read was the notice of his own burn. The
/// broker comes back from before it, and Alice, who was away, writes one message. The record is as
/// long as before and another one, though Bob never held a message at that position.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_in_the_place_of_a_burn_notice_names_the_broker() {
    let mut f = Fixture::with_humans(2, &[1]).await;
    let space = f.space;
    let address = f.address.clone();
    // Whoever burns a message ends the epoch with a commit of their own, unless the space does
    // without. Here it does, so that nothing follows the notice.
    let owner = f.members[0].endpoint();
    let known = owner.managed_policy(space).await.unwrap().generation;
    let (change, _) = owner
        .change_space_policy(
            space,
            known,
            rtk_sdk::space_management::PolicyChange {
                retention_options: Some(rtk_sdk::space_management::RetentionOptions {
                    allowed_triggers: Default::default(),
                    compact_tombstones: false,
                    force_mls_update: false,
                    reporting: true,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let client = f.members[0].sequencer().await.unwrap();
    let change = client.wait_accepted(change, WAIT).await.unwrap();
    drop(client);
    team::until(async || {
        let info = f.members[1].endpoint().space_info(space).await;
        info.unwrap().cursor >= change
    })
    .await;
    for member in f.members.drain(..) {
        stop(std::sync::Arc::into_inner(member).expect("nothing else holds the runtime")).await;
    }
    let home = tempfile::tempdir().unwrap();
    let mut broker = Broker {
        directory: home.path().join("broker"),
        address: f.broker.local_addr(),
        running: None,
    };
    f.broker.shutdown().await;
    broker.copy_from(&f.dirs[0].path().join("broker"));
    broker.start().await;
    let key = f.devices[1].clone();
    let mut bob = Member::start(f.dirs.pop().unwrap(), key, &address).await;
    let solo = bob.daemon.rtk(&["up", "--broker", &address]).await["solo"]["space"].clone();
    bob.say(id(&solo), "before the backup").await;
    bob.hears(id(&solo), "before the backup").await;
    bob.say(space, "said in haste").await;
    let hasty = bob.hears(space, "said in haste").await;
    broker.stop().await;
    let backup = home.path().join("backup");
    copy(&broker.directory, &backup);
    broker.start().await;
    team::until(async || {
        let reply = bob.daemon.reply(&["burn"], json!({ "message": hasty }));
        reply.await["status"] == "completed"
    })
    .await;
    team::until(async || {
        let read = bob
            .daemon
            .reply(&["message", "read"], json!({ "message": hasty }));
        read.await["status"] == "reported"
    })
    .await;
    drop(bob.daemon.process.take());
    let state = std::mem::replace(&mut bob.daemon.state, tempfile::tempdir().unwrap());
    let runtime = team::open_runtime(state.path()).await;
    let last = runtime.endpoint().space_info(space).await.unwrap().cursor;
    stop(runtime).await;

    broker.stop().await;
    let (end, item): (i64, Vec<u8>) = rusqlite::Connection::open(
        broker.directory.join("primary.db"),
    )
    .unwrap()
    .query_row(
        "SELECT seq, ciphertext FROM space_log WHERE space_id = ?1 ORDER BY seq DESC LIMIT 1",
        [space.as_bytes().as_slice()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .unwrap();
    assert_eq!(
        i64::try_from(last.0).unwrap(),
        end,
        "Bob read all there was"
    );
    assert!(
        item.windows(10).any(|word| word == b"burn_proof"),
        "and the notice of his burn was the last of it"
    );
    std::fs::remove_dir_all(&broker.directory).unwrap();
    copy(&backup, &broker.directory);
    broker.start().await;
    let alice = team::open_runtime(f.dirs[0].path()).await;
    alice.start_remote_broker(&address).await.unwrap();
    let endpoint = alice.endpoint();
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let said = endpoint
        .send_text(space, thread, "what did I miss?".into())
        .await
        .unwrap();
    let client = alice.sequencer().await.unwrap();
    let said = client.wait_accepted(said, WAIT).await.unwrap();
    assert!(said >= last, "the record is as long as before");
    drop(client);
    stop(alice).await;

    // The broker's record of the device may be older, too. That holds everything until a person
    // takes it, and Bob's daemon does not attach before.
    bob.daemon = resume(state).await;
    let up = ["up", "--broker", &address];
    let (_, attached) = bob.daemon.cli(&up, None).await;
    if attached["reply"]["status"] != "completed" {
        let outcome = &attached["reply"]["outcome"];
        assert_eq!(outcome, "policy-input-stale", "{attached}");
        bob.accept_device_loss().await;
        bob.daemon.rtk(&up).await;
    }
    let mut status = Value::Null;
    team::until(async || {
        status = bob
            .done(&["space", "recovery"], json!({ "space": space }))
            .await;
        !status["contradiction"].is_null()
    })
    .await;
    assert_eq!(
        status["contradiction"]["fault"]["party"], "broker",
        "{status}"
    );
    let lost = status["broker_regressions"].as_array().unwrap();
    assert!(lost.iter().all(|of| of["scope"] == "device"), "{status}");
    // Acknowledgment is neither a vote nor agreement to a fresh group.
    // The last position before the conflict is a limit, never a checkpoint
    // that everybody can be assumed to have seen.
    let evidence = &status["contradiction"];
    assert_eq!(evidence["fault"]["last_before"], last.0 - 1, "{status}");
    let guidance = evidence["guidance"].as_str().unwrap();
    for part in [
        "does not prove agreement",
        "quorum",
        "fresh encrypted group",
        "each remaining member",
    ] {
        assert!(guidance.contains(part), "{guidance}");
    }
    let recover = ["space", "recover"];
    let acknowledge = json!({"step": "acknowledge-contradiction", "space": space});
    let (outcome, proposal, _) = bob.told(&recover, acknowledge).await;
    assert_eq!(outcome, Outcome::CeremonyRequired);
    bob.confirm(&proposal).await;
    for args in [
        json!({"step":"propose","space":space}),
        json!({"step":"propose","space":space,"members":[bob.principal]}),
    ] {
        let (outcome, proposal, reason) = bob.told(&recover, args).await;
        assert_eq!(outcome, Outcome::Fenced, "{reason}");
        assert!(proposal.is_null());
        assert_eq!(reason, guidance);
    }
    let name = space.to_string();
    // Stop before decoding the operator's inputs or asking for any vote.
    let path = home.path().join("unread.json");
    std::fs::write(&path, r#"{"offer":"unread","vote":"unread"}"#).unwrap();
    let file = path.to_str().unwrap();
    for command in [
        vec!["space", "successors", &name],
        vec!["space", "approve-successor", &name, "--offer", file],
        vec![
            "space",
            "successors",
            &name,
            "--follow",
            "--offer",
            file,
            "--vote",
            file,
        ],
    ] {
        let (_, reply) = bob.daemon.cli(&command, None).await;
        assert_eq!(reply["reply"]["outcome"], "capability-absent", "{reply}");
        assert_eq!(reply["reply"]["reason"], guidance, "{reply}");
        assert!(reply["reply"]["proposal_id"].is_null());
    }
    assert_eq!(
        bob.send(space, "still stopped").await["outcome"],
        "policy-denied"
    );
    let after = bob
        .done(&["space", "recovery"], json!({"space": space}))
        .await;
    assert!(!after["contradiction"]["acknowledged_at"].is_null());
    assert_eq!(
        after["contradiction"]["evidence_digest"],
        evidence["evidence_digest"]
    );
    bob.say(id(&solo), "my other space goes on").await;
    bob.hears(id(&solo), "my other space goes on").await;
    broker.stop().await;
}

/// PRD §8.6. A stopped endpoint keeps the header until the operator supplies its signed proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn monitoring_compact_tombstones_requires_a_covering_checkpoint() {
    use rtk_sdk::space_management::{PolicyChange, RetentionOptions};
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    let mut f = Fixture::with_members(2).await;
    let runtime = &f.members[0];
    let (space, info) = runtime.own_space().await.unwrap();
    let owner = runtime.endpoint();
    let known = owner.managed_policy(space).await.unwrap().generation;
    let (change, _) = owner
        .change_space_policy(
            space,
            known,
            PolicyChange {
                retention_options: Some(RetentionOptions {
                    allowed_triggers: Default::default(),
                    compact_tombstones: true,
                    force_mls_update: false,
                    reporting: true,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let client = runtime.sequencer().await.unwrap();
    client.wait_accepted(change, WAIT).await.unwrap();
    let sent = owner
        .send(rtk_sdk::Compose::new(
            space,
            info.main_thread,
            Payload::Text(rtk_proto::TextPayload {
                text: "burn then compact".into(),
                supersedes: None,
            }),
        ))
        .await
        .unwrap();
    client.wait_accepted(sent, WAIT).await.unwrap();
    let target = owner.sent_ref(sent).await.unwrap();
    client
        .burn(owner.request_burn(target).await.unwrap())
        .await
        .unwrap();
    client.synchronize_burns().await.unwrap();
    let checkpoint = owner.chain_checkpoint(space).await.unwrap();
    drop(client);
    for member in f.members.drain(..) {
        stop(std::sync::Arc::into_inner(member).unwrap()).await;
    }
    let state = f.dirs[0].path();
    let path = state.join("checkpoints.rce");
    let compact = |proofs: Vec<Signed<rtk_proto::Checkpoint>>| {
        std::fs::write(&path, rtk_codec::to_vec(&proofs).unwrap()).unwrap();
        std::process::Command::new(&binary)
            .args(["compact-tombstones", "--state-dir"])
            .arg(state)
            .args(["--space", &space.to_string(), "--checkpoints"])
            .arg(&path)
            .output()
            .unwrap()
    };
    let refused = compact(vec![]);
    assert!(!refused.status.success(), "{refused:?}");
    let before = team::open_runtime(state).await;
    assert!(
        before
            .endpoint()
            .history_entry(target)
            .await
            .unwrap()
            .is_some()
    );
    stop(before).await;
    let done = compact(vec![checkpoint]);
    assert!(done.status.success(), "{done:?}");
    assert_eq!(serde_json::from_slice::<usize>(&done.stdout).unwrap(), 1);
    let after = team::open_runtime(state).await;
    assert!(
        after
            .endpoint()
            .history_entry(target)
            .await
            .unwrap()
            .is_none()
    );
    stop(after).await;
    f.close().await;
}

/// PRD §4.6. Only the other member survives with a record of the newer generation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn member_checkpoint_survives_a_joint_restore() {
    let mut f = Fixture::with_humans(2, &[1]).await;
    for member in f.members.drain(..) {
        stop(std::sync::Arc::into_inner(member).unwrap()).await;
    }
    let home = tempfile::tempdir().unwrap();
    let mut broker = Broker {
        directory: home.path().join("broker"),
        address: f.broker.local_addr(),
        running: None,
    };
    f.broker.shutdown().await;
    let original = f.dirs[0].path().join("broker");
    copy(&original, &broker.directory);
    let saved = f.dirs.pop().unwrap();
    let working = tempfile::tempdir().unwrap();
    assert!(
        std::process::Command::new("cp")
            .arg("-a")
            .arg(saved.path().join("."))
            .arg(working.path())
            .status()
            .unwrap()
            .success()
    );
    broker.start().await;
    let bob = Member::start(working, f.devices[1].clone(), &f.address).await;
    let alice = Member::start(f.dirs.pop().unwrap(), f.devices[0].clone(), &f.address).await;
    for word in ["first", "second", "third"] {
        bob.say(f.space, word).await;
        alice.hears(f.space, word).await;
    }
    let status = bob.daemon.rtk(&["daemon", "status"]).await;
    let generation = status["device_checkpoint"]["local"]
        .as_u64()
        .expect("local generation");
    team::until(async || {
        let status = bob.daemon.rtk(&["daemon", "status"]).await;
        status["device_checkpoint"]["member"]
            .as_u64()
            .is_some_and(|g| g >= generation)
    })
    .await;
    drop(bob);
    broker.stop().await;
    std::fs::remove_dir_all(&broker.directory).unwrap();
    copy(&original, &broker.directory);
    broker.start().await;
    let restored = resume(saved).await;
    // The observation may reach the server before or after the device reconnects.
    restored.cli(&["up", "--broker", &f.address], None).await;
    team::until(async || {
        let status = restored.rtk(&["daemon", "status"]).await;
        let check = &status["device_checkpoint"];
        check["member"].as_u64().is_some_and(|g| g >= generation)
            && check["broker"].as_u64().is_some_and(|g| g < generation)
            && check["regressed"] == true
    })
    .await;
    let recovery = restored
        .done(&["space", "recovery"], json!({"space": f.space}))
        .await;
    assert!(
        recovery["broker_regressions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|loss| loss["scope"] == "device" && loss["acknowledged_at"].is_null())
    );
    broker.stop().await;
}
