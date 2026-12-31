//! Two shipped `rtkd` of one org on a standalone broker, through their local APIs alone: a person
//! joins a space while a call runs in it, joins the call and is heard (PRD §6.14, §4.3, §7.7), and
//! a space that requires a recent verification holds what is written there while nobody answers
//! (§7.7, SEC-7.7-VERIFY-STATES). A daemon that was off while the space changed goes on in it, and
//! one started from an older copy of its state is readmitted (§4.6).
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-calls/tests/common/forwarder.rs"]
mod forwarder;
#[path = "support/join.rs"]
mod join;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::{Backend, Env};
use rtk_api::{dto::*, ops};
use rtk_types::{Confidentiality, DeviceId, DurationMs, Outcome, PrincipalId, RequestId, SpaceId};
use std::time::Duration;
use support::{Daemon, Process, completed};

struct Pair {
    _env: Env,
    _broker: Process,
    remote: String,
    alice: Daemon,
    bob: Daemon,
    /// Who they are: Alice, then Bob.
    people: [(PrincipalId, DeviceId); 2],
    space: SpaceId,
}

async fn until<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    tokio::time::timeout(Duration::from_secs(120), async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

async fn up(daemon: &Daemon, remote: &str) -> UpResult {
    let request = UpRequest {
        broker: Some(remote.into()),
        display_name: None,
    };
    completed(daemon.call::<ops::Up>(&request).await)
}

/// Alice's and Bob's daemons, and a space of Alice's that anybody who knows its ID may ask to join.
async fn pair() -> Pair {
    pair_and(0).await.0
}

/// [`pair`], with `more` daemons of the same org that are in no space of theirs.
async fn pair_and(more: usize) -> (Pair, Vec<(Daemon, PrincipalId)>) {
    paired("", more, true).await
}

/// [`pair_and`], with these further `calls` settings in every daemon's configuration. Without
/// `introduced` they know each other by the broker's own log alone, which `rtk connect` gives a
/// person as well and whoever posts into a link's box needs.
async fn paired(calls: &str, more: usize, introduced: bool) -> (Pair, Vec<(Daemon, PrincipalId)>) {
    transport_pair(calls, more, introduced, None, Confidentiality::Sealed).await
}

async fn transport_pair(
    calls: &str,
    more: usize,
    introduced: bool,
    faults: Option<&str>,
    confidentiality: Confidentiality,
) -> (Pair, Vec<(Daemon, PrincipalId)>) {
    let media = support::binary("rtk-calls", "rtk-calls-media").await;
    support::binary("rtk-calls", "rtk-forwarder").await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let config = format!(
        "[calls]\nbind_ip=\"127.0.0.1\"\nmeasured_downlink_bps=160000\ncomponent_directory={:?}\n{calls}",
        media.parent().unwrap()
    );
    let configs = vec![config.as_str(); 2 + more];
    let (mut daemons, broker, remote) = if let Some(faults) = faults {
        provisioned::restricted_team(&env, &configs, faults).await
    } else if confidentiality == Confidentiality::Transparent {
        provisioned::moderated_team(&env, &configs, 0).await
    } else if introduced {
        provisioned::team(&env, &configs).await
    } else {
        provisioned::strangers(&env, &configs).await
    };
    let mut others = Vec::new();
    for other in daemons.split_off(2) {
        let principal = up(&other, &remote).await.principal;
        others.push((other, principal));
    }
    let (bob, alice) = (daemons.pop().unwrap(), daemons.pop().unwrap());
    let people = [up(&alice, &remote).await, up(&bob, &remote).await];
    let space = join::space(
        &alice,
        confidentiality,
        vec!["call.sframe".parse().unwrap()],
    )
    .await;
    let pair = Pair {
        _env: env,
        _broker: broker,
        remote,
        alice,
        bob,
        people: people.map(|up| (up.principal, up.device)),
        space,
    };
    (pair, others)
}

impl Pair {
    /// Bob asks to join, Alice approves, and Bob's daemon is a member.
    async fn bob_joins(&self) {
        self.joins(&self.bob).await;
    }

    /// `who` asks to join, Alice approves, and its daemon is a member.
    async fn joins(&self, who: &Daemon) {
        join::admit(&self.alice, who, self.space).await;
    }

    async fn view(&self, daemon: &Daemon) -> SpaceView {
        let request = SpaceRequest { space: self.space };
        completed(daemon.call::<ops::SpaceGet>(&request).await)
    }

    /// Alice's daemon seals `text`, or says why it does not.
    async fn alice_says(&self, text: &str, key: u8) -> Outcome {
        self.says(&self.alice, text, key).await
    }

    async fn says(&self, who: &Daemon, text: &str, key: u8) -> Outcome {
        let message = MessageSendRequest {
            automatic: None,
            role_mentions: Vec::new(),
            space: self.space,
            thread: None,
            text: text.into(),
            idempotency_key: RequestId::from_bytes([key; 16]),
            reply_to: None,
            quote: None,
            mentions: vec![],
            refs: vec![],
            attachments: vec![],
            wake: rtk_types::WakeLevel::None,
            wake_targets: vec![],
            retention: None,
            burn: None,
            derivative_policy: None,
        };
        match who.call::<ops::MessageSend>(&message).await.reply {
            Reply::Reported { outcome, .. } => outcome,
            // The broker took it before the daemon stopped waiting: it was queued all the same.
            Reply::Completed { .. } => Outcome::DurablyQueued,
        }
    }

    /// Alice admits Carol, changes a role, writes, and removes Carol again, all of it while Bob's
    /// daemon is off.
    async fn a_night_without_bob(&self, (carol, principal): &(Daemon, PrincipalId), night: u8) {
        self.joins(carol).await;
        let role = RoleWriteRequest {
            space: self.space,
            role: format!("night-{night}"),
            if_generation: rtk_types::Generation(0),
            rights: vec![rtk_policy::Right::new("wake:urgent").unwrap()],
            constraints: vec![],
            holders: vec![self.people[1].0],
            parents: vec![],
            expires: None,
            reason: "decided while Bob slept".into(),
            stop: vec![],
        };
        self.alice.call::<ops::RoleCreate>(&role).await;
        self.alice_says(&format!("written in night {night}"), night)
            .await;
        let gone = RemoveRequest {
            space: self.space,
            principal: *principal,
            since: None,
            device: None,
        };
        completed(self.alice.call::<ops::SpaceRemove>(&gone).await);
    }

    async fn rejoining(&self, daemon: &Daemon) -> Vec<SpaceId> {
        completed(daemon.call::<ops::DaemonStatus>(&Empty {}).await).rejoining
    }

    async fn bob_reads(&self, text: &str) {
        self.reads(&self.bob, text).await;
    }

    async fn reads(&self, who: &Daemon, text: &str) {
        until(text, || self.has(who, text)).await;
    }

    async fn has(&self, who: &Daemon, text: &str) -> bool {
        self.message(who, text).await.is_some()
    }

    async fn message(&self, who: &Daemon, text: &str) -> Option<rtk_types::MessageRef> {
        let search = SearchRequest {
            space: Some(self.space),
            query: text.into(),
            page: PageRequest {
                space: Some(self.space),
                ..Default::default()
            },
        };
        let found = completed(who.call::<ops::MessageSearch>(&search).await);
        let mut items = found.items.iter();
        let found = items.find(|item| item.text.as_deref() == Some(text));
        found.map(|item| item.message)
    }

    async fn may(&self, who: PrincipalId, operation: &str, daemon: &Daemon) -> bool {
        let request = AuthorityRequest {
            space: self.space,
            principal: who,
            operation: Some(operation.into()),
            thread: None,
        };
        let view = completed(daemon.call::<ops::AuthorityGet>(&request).await);
        view.decision.unwrap().allowed
    }
}

#[path = "support/live_voice.rs"]
mod live_voice;
use live_voice::heard;

/// A daemon that nobody used for longer than its authority lasts is as ready as one that was just
/// started (§5.1), also while its transparency log cannot be checked, as here: these daemons pin the
/// log of the test's own directory, which the broker does not serve. It waits for real, because the
/// shipped programs have only the system's clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_left_alone_past_the_limit_still_changes_a_role() {
    let pair = pair().await;
    // Built now, so that what follows is the daemon's own quiet time.
    support::binary("rtk-cli", "rtk").await;
    let limit = rtk_types::defaults::REVOCATION_FEED_FRESHNESS.as_millis();
    tokio::time::sleep(Duration::from_millis(limit) + Duration::from_secs(90)).await;
    let alice = pair.people[0].0;
    let role = serde_json::json!({
        "space": pair.space,
        "role": "quiet",
        "if_generation": 0,
        "rights": ["wake:urgent"],
        "constraints": [],
        "holders": [alice],
        "parents": [],
        "expires": null,
        "reason": "after a quiet while",
    });
    // A failed check of the log is made up for within seconds, and may fall right before this.
    let mut reply = serde_json::Value::Null;
    for _ in 0..3 {
        let arguments = role.to_string();
        let (_, answer) = pair
            .alice
            .cli(&["role", "create", "--args", &arguments], None)
            .await;
        reply = answer["reply"].clone();
        if reply["outcome"] != "policy-input-stale" {
            break;
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
    }
    assert_eq!(reply["outcome"], "durably-queued", "{reply}");
    let said = reply["reason"].as_str().unwrap_or_default();
    assert!(said.starts_with("In effect since position"), "{reply}");
    assert!(pair.may(alice, "wake:urgent", &pair.alice).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_admitted_during_a_call_finds_it_and_is_heard_in_it() {
    let pair = pair().await;
    let [(alice, alice_device), (bob, bob_device)] = pair.people;
    let role = |name: &str, holder: PrincipalId| {
        serde_json::json!({
            "space": pair.space,
            "role": name,
            "if_generation": 0,
            "rights": ["call:start", "call:join"],
            "constraints": [],
            "holders": [holder],
            "parents": [],
            "expires": null,
            "reason": "calls for the team",
        })
        .to_string()
    };
    let arguments = role("host", alice);
    let (status, reply) = pair
        .alice
        .cli(&["role", "create", "--args", &arguments], None)
        .await;
    assert_eq!(status.code(), Some(8), "{reply}");
    until("Alice may call", || {
        pair.may(alice, "call:start", &pair.alice)
    })
    .await;
    let threads = PageRequest {
        space: Some(pair.space),
        ..Default::default()
    };
    let threads = completed(pair.alice.call::<ops::ThreadList>(&threads).await);
    let start = CallStartRequest {
        space: pair.space,
        thread: threads.items[0].thread,
        hidden_speaking: true,
        wake: Default::default(),
        wake_targets: vec![],
    };
    let started = completed(pair.alice.call::<ops::CallStart>(&start).await).call;
    let call = CallRequest {
        announcement: started.announcement,
    };
    completed(pair.alice.call::<ops::CallJoin>(&call).await);

    pair.bob_joins().await;
    // The state he was handed names the call and Alice's role. Nobody but Alice was there to hand
    // it to him or to confirm it, so her word is the state.
    let listed = PageRequest {
        space: Some(pair.space),
        ..Default::default()
    };
    let calls = completed(pair.bob.call::<ops::CallList>(&listed).await).items;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].announcement, call.announcement);
    assert_eq!(calls[0].participants, vec![alice_device]);
    assert!(pair.may(alice, "call:start", &pair.bob).await);
    assert_eq!(
        pair.view(&pair.bob).await.confirmation,
        SpaceConfirmation::Confirmed
    );
    let refused = pair.bob.call::<ops::CallJoin>(&call).await.reply;
    assert!(
        matches!(
            refused,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                ..
            }
        ),
        "{refused:?}"
    );

    let arguments = role("guest", bob);
    let (status, reply) = pair
        .alice
        .cli(&["role", "create", "--args", &arguments], None)
        .await;
    assert_eq!(status.code(), Some(8), "{reply}");
    until("Bob may join the call", || {
        pair.may(bob, "call:join", &pair.bob)
    })
    .await;
    completed(pair.bob.call::<ops::CallJoin>(&call).await);
    for daemon in [&pair.alice, &pair.bob] {
        until("both are connected", || async {
            let status = completed(daemon.call::<ops::CallMediaStatus>(&call).await);
            status.connected && status.call.participants.len() == 2
        })
        .await;
    }
    heard(&pair.alice, alice_device, &pair.bob, &call).await;
    heard(&pair.bob, bob_device, &pair.alice, &call).await;
    completed(pair.alice.call::<ops::CallEnd>(&call).await);
    until("the call is over for Bob", || async {
        let left = completed(pair.bob.call::<ops::CallList>(&listed).await);
        left.items.is_empty()
    })
    .await;

    // The space's policy issuer takes the right back from Bob alone; his role still names it (§12.2).
    let about = AuthorityRequest {
        space: pair.space,
        principal: bob,
        operation: None,
        thread: None,
    };
    let held = completed(pair.alice.call::<ops::AuthorityGet>(&about).await);
    let arguments = serde_json::json!({
        "space": pair.space,
        "principal": bob,
        "if_generation": held.policy_generation,
        "authority": { "withheld_rights": ["call:join"] },
    })
    .to_string();
    let (status, reply) = pair
        .alice
        .cli(&["authority", "set", "--args", &arguments], None)
        .await;
    assert_eq!(status.code(), Some(8), "{reply}");
    until("Bob may join no call", || async {
        !pair.may(bob, "call:join", &pair.bob).await
    })
    .await;
    assert!(pair.may(bob, "send", &pair.bob).await);
}

/// Somebody who is in no space of theirs forwards the call (PRD §6.14): the operator grants Alice
/// access with the shipped program, and her daemon starts no forwarder of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_is_forwarded_by_somebody_who_is_not_in_it() {
    let program = support::binary("rtk-calls", "rtk-forwarder").await;
    let mut service = forwarder::Service::start(&program, None);
    let access = service.grant("alice");
    let (pair, _) = paired(&format!("forwarder_access={access:?}\n"), 0, true).await;
    let [(alice, alice_device), (bob, bob_device)] = pair.people;
    pair.bob_joins().await;
    let role = serde_json::json!({
        "space": pair.space,
        "role": "callers",
        "if_generation": 0,
        "rights": ["call:start", "call:join"],
        "constraints": [],
        "holders": [alice, bob],
        "parents": [],
        "expires": null,
        "reason": "calls for the team",
    })
    .to_string();
    let (status, reply) = pair
        .alice
        .cli(&["role", "create", "--args", &role], None)
        .await;
    assert_eq!(status.code(), Some(8), "{reply}");
    for daemon in [&pair.alice, &pair.bob] {
        until("both may call", || async {
            pair.may(alice, "call:start", daemon).await && pair.may(bob, "call:join", daemon).await
        })
        .await;
    }
    let page = PageRequest {
        space: Some(pair.space),
        ..Default::default()
    };
    let threads = completed(pair.alice.call::<ops::ThreadList>(&page).await);
    completed(
        pair.alice
            .call::<ops::CallSetSpeakingMode>(&SpeakingModeRequest {
                space: pair.space,
                if_generation: rtk_types::Generation(0),
                hidden_speaking: false,
            })
            .await,
    );
    let start = CallStartRequest {
        space: pair.space,
        thread: threads.items[0].thread,
        hidden_speaking: false,
        wake: Default::default(),
        wake_targets: vec![],
    };
    let started = completed(pair.alice.call::<ops::CallStart>(&start).await).call;
    let call = CallRequest {
        announcement: started.announcement,
    };
    until("Bob sees the call", || async {
        let calls = completed(pair.bob.call::<ops::CallList>(&page).await);
        calls.items.len() == 1
    })
    .await;
    let inventory = completed(
        pair.alice
            .call::<ops::SpaceInventory>(&SpaceRequest { space: pair.space })
            .await,
    );
    assert!(
        inventory.exported_objects.contains("call forwarding"),
        "{}",
        inventory.exported_objects
    );
    // Before he joins, his inbox tells him who will see him connect.
    let told = format!("started a call that {} forwards", forwarder::OPERATOR);
    until("Bob is told who forwards it", || async {
        let (_, inbox) = pair.bob.cli(&["inbox"], None).await;
        inbox.to_string().contains(&told)
            && inbox.to_string().contains("video stream sizes and times")
    })
    .await;
    completed(pair.alice.call::<ops::CallJoin>(&call).await);
    completed(pair.bob.call::<ops::CallJoin>(&call).await);
    heard(&pair.alice, alice_device, &pair.bob, &call).await;
    heard(&pair.bob, bob_device, &pair.alice, &call).await;
    // No GUI or physical camera is needed to supply and render raw planes.
    for (camera, viewer, device, luma) in [
        (&pair.alice, &pair.bob, alice_device, 48u8),
        (&pair.bob, &pair.alice, bob_device, 196u8),
    ] {
        let mut input = CallVideoInput {
            announcement: call.announcement,
            pixels: vec![128; 345_600],
        };
        input.pixels[..640 * 360].fill(luma);
        until("the other camera is visible", || async {
            completed(camera.call::<ops::CallVideoWrite>(&input).await);
            let pictures = completed(viewer.call::<ops::CallVideoRead>(&call).await);
            pictures.frames.iter().any(|frame| {
                frame.sender == device
                    && frame.pixels.len() == 345_600
                    && frame.pixels[640 * 180].abs_diff(luma) < 10
                    && frame.pixels[300_000].abs_diff(128) < 10
            })
        })
        .await;
        input.pixels.clear();
        completed(camera.call::<ops::CallVideoWrite>(&input).await);
    }
    heard(&pair.alice, alice_device, &pair.bob, &call).await;
    // Nobody else forwards it: it ends with that program.
    service.end();
    for daemon in [&pair.alice, &pair.bob] {
        until("the call is over", || async {
            let calls = completed(daemon.call::<ops::CallList>(&page).await);
            calls.items.is_empty()
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn content_waits_for_a_recent_verification_and_leaves_with_it() {
    let mut pair = pair().await;
    pair.bob_joins().await;
    let minute = DurationMs::from_mins(1);
    let update = SpaceUpdateRequest {
        space: pair.space,
        if_generation: pair.view(&pair.alice).await.policy_generation,
        confidentiality: None,
        discoverability: None,
        retention: None,
        required_capabilities: None,
        required_proven: Vec::new(),
        policy: None,
        profile: None,
        history_policy: None,
        archive_custodians: None,
        witnesses: None,
        kt_max_staleness: None,
        verified_within: Some(VerifiedWithinPolicy::Within(minute)),
        goes_public: false,
        register_writers: None,
    };
    let other = pair.view(&pair.bob).await;
    assert!(
        other
            .label_text
            .contains("its own claim of capability support")
    );
    assert!(
        other
            .required_capabilities
            .iter()
            .any(|id| id.as_str() == "call.sframe")
    );
    let mut strict = update.clone();
    strict.required_proven.push("call.sframe".parse().unwrap());
    let response = pair.alice.call::<ops::SpaceUpdate>(&strict).await;
    assert!(matches!(response.reply, Reply::Reported {
        outcome: Outcome::UnsupportedRequirement { id }, ..
    } if id.as_str() == "call.sframe"));
    assert_eq!(
        pair.view(&pair.alice).await.policy_generation,
        update.if_generation
    );
    completed(pair.alice.call::<ops::SpaceUpdate>(&update).await);
    // The daemons compare by themselves, and what waited for that leaves.
    pair.alice_says("while bob answers", 1).await;
    pair.bob_reads("while bob answers").await;
    let verification = pair.view(&pair.alice).await.verification;
    assert_eq!(verification.required_within, Some(minute));
    assert!(verification.verified_at.is_some());

    // Bob's daemon is gone for longer than the space allows.
    drop(pair.bob.process.take());
    until("the verification is too old", || async {
        pair.view(&pair.alice).await.verification.content_held
    })
    .await;
    assert_eq!(
        pair.alice_says("while bob is away", 2).await,
        Outcome::VerificationStale
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(pair.view(&pair.alice).await.verification.content_held);

    pair.bob.restart().await;
    up(&pair.bob, &pair.remote).await;
    pair.bob_reads("while bob is away").await;
}

/// A member admitted without history can still find and close a standing disclosure (§13.8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_administrator_ends_a_link_from_the_room_indicator() {
    let pair = pair().await;
    let space = pair.space;
    let expiry =
        rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_hours(2));
    let created = completed(
        pair.alice
            .call::<ops::LinkCreate>(&LinkCreateRequest {
                receive_for: None,
                drop_offer: None,
                passphrase_transfer: None,
                uses: Some(3),
                shortener: None,
                space,
                level: rtk_types::LinkLevel::L1,
                verb: rtk_policy::LinkVerb::Post,
                mode: Some(rtk_policy::RetrievalMode::Repeatable),
                messages: vec![],
                expiry: Some(expiry),
                rights: vec![],
                gateway: None,
                approval: None,
                gateway_endpoint: None,
                secret_intake: None,
                join: None,
                enroll: None,
            })
            .await,
    );
    let link = created.link;
    pair.bob_joins().await;
    let indicator = completed(
        pair.bob
            .call::<ops::SpaceInventory>(&SpaceRequest { space })
            .await,
    )
    .exported_objects;
    assert!(indicator.contains("1 live sealed link"));
    assert!(indicator.contains(&link.to_string()));
    assert!(indicator.contains(&expiry.rfc3339()));
    let view = completed(pair.bob.call::<ops::LinkGet>(&LinkRequest { link }).await);
    assert!(view.credential_transfer.is_none());
    assert!(!view.public_url.contains('#'));

    let principal = pair.people[1].0;
    let role = RoleWriteRequest {
        space,
        role: "administrators".into(),
        if_generation: rtk_types::Generation(0),
        rights: vec![rtk_policy::Right::new("space:admin").unwrap()],
        constraints: vec![],
        holders: vec![principal],
        parents: vec![],
        expires: None,
        reason: "manage outstanding links".into(),
        stop: vec![],
    };
    let response = pair.alice.call::<ops::RoleCreate>(&role).await;
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::DurablyQueued,
            ..
        }
    ));
    until("the new member administers the space", || async {
        let request = AuthorityRequest {
            space,
            principal,
            operation: None,
            thread: None,
        };
        completed(pair.bob.call::<ops::AuthorityGet>(&request).await)
            .rights
            .iter()
            .any(|r| r.as_str() == "space:admin")
    })
    .await;
    completed(
        pair.bob
            .call::<ops::LinkRevoke>(&LinkRevokeRequest {
                link,
                remove_guests: false,
            })
            .await,
    );
    assert!(completed(pair.alice.call::<ops::LinkGet>(&LinkRequest { link }).await).revoked);
    let after = completed(
        pair.bob
            .call::<ops::SpaceInventory>(&SpaceRequest { space })
            .await,
    )
    .exported_objects;
    assert!(!after.contains(&link.to_string()));
    assert!(!after.contains("unverified"));
}

/// A secret drop box in the pair's space for `creator`, by its URL.
async fn secret_box(pair: &Pair, daemon: &Daemon, creator: PrincipalId) -> String {
    let golden: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let mut metadata = golden["secret.put"]["metadata"].clone();
    metadata["space"] = serde_json::json!(pair.space);
    metadata["recipients"] = serde_json::json!([creator]);
    metadata["display_name"] = "deposited credential".into();
    metadata["origin"] = "import".into();
    metadata["value_len"] = 0.into();
    metadata["declared_entropy_bits"] = 256.into();
    metadata["policy"]["budget"] = serde_json::json!({
        "mode": "partitioned", "uses": 2, "slices": [{"recipient": creator, "size": 2}],
    });
    metadata["policy"]["expiry"] = serde_json::json!(now.saturating_add(DurationMs::from_hours(1)));
    metadata["policy"]["q_l"] = 16.into();
    metadata["policy"]["require_charged"] = false.into();
    metadata["policy"]["acknowledgments"] = serde_json::json!(["acknowledged: reveal-equivalent"]);
    metadata["policy"]["contained_uses"] = serde_json::json!([{
        "form": {"kind": "http-header", "name": "authorization"},
        "destination": {
            "kind": "origin", "origin": "https://api.example", "method": "GET", "path_prefix": "/",
        },
        "rate": {"uses": 10, "per": 60_000},
    }]);
    let request = LinkCreateRequest {
        receive_for: None,
        drop_offer: None,
        passphrase_transfer: None,
        uses: Some(2),
        shortener: None,
        space: pair.space,
        level: rtk_types::LinkLevel::L1,
        verb: rtk_policy::LinkVerb::Post,
        mode: Some(rtk_policy::RetrievalMode::Repeatable),
        messages: vec![],
        expiry: Some(now.saturating_add(DurationMs::from_hours(2))),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: Some(Box::new(serde_json::from_value(metadata).unwrap())),
        join: None,
        enroll: None,
    };
    let arguments = serde_json::to_string(&request).unwrap();
    let (status, created) = daemon
        .cli(&["link", "create", "--args", &arguments], None)
        .await;
    assert!(status.success(), "{created}");
    let url = created["reply"]["result"]["share_url"].as_str().unwrap();
    url.to_owned()
}

/// The deposited secrets that `daemon` keeps its creator's authority over.
fn deposited(daemon: &Daemon) -> Vec<rtk_types::SecretHandleId> {
    let Ok(records) = std::fs::read_dir(daemon.state.path().join("secret-policies")) else {
        return Vec::new();
    };
    records
        .filter_map(|record| {
            let path = record.unwrap().path();
            rtk_types::SecretHandleId::from_bare_str(path.file_stem()?.to_str()?).ok()
        })
        .collect()
}

/// What the custodian of the stopped daemon in `state` recorded of `handle`, by its own ledger.
async fn custodian_ledger(
    state: &std::path::Path,
    handle: rtk_types::SecretHandleId,
) -> Vec<rtk_custodian::LedgerEvent> {
    use rtk_crypto::{FileKeyStore, MachineId, MachineKey, Unlock};
    let directory = state.join("custodian");
    let machine = MachineId::detect().unwrap();
    let key = MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let keys = FileKeyStore::open(
        &directory.join("keys.rce"),
        Unlock::MachineKey(&key),
        &machine,
    )
    .unwrap();
    let custodian = rtk_custodian::Custodian::open(rtk_custodian::CustodianConfig {
        deployment_keys: None,
        verifier: None,
        store: rtk_custodian::StoreConfig::Sqlite(directory.join("custodian.db")),
        key_store: std::sync::Arc::new(keys),
        clock: std::sync::Arc::new(rtk_env::SystemClock),
        network: None,
        compute: std::sync::Arc::new(
            rtk_crypto::ComputePool::new(
                std::num::NonZeroUsize::MIN,
                std::num::NonZeroUsize::new(16).unwrap(),
            )
            .unwrap(),
        ),
        conformance: rtk_custodian::ConformanceInput {
            issued_at: rtk_env::Clock::now(&rtk_env::SystemClock),
            facts: rtk_secrets::custody::Conformance {
                claimed: rtk_types::CustodianClass::Sc3,
                signed_build_statement: false,
                kt_digest_bound: false,
                every_construction_listed: false,
                reproducible_harness_pass: false,
                pinned_vendor_attestation: false,
                key_build_binding: false,
                attested_until: None,
            },
            build_digest: [7; 32],
            constructions: vec!["the stopped daemon's custodian, opened to read its ledger".into()],
        },
        cells: rtk_custodian::CellBackend::Unavailable,
        rng: Box::new(rand_core::OsRng),
        gate_minted_lifetime: rtk_custodian::CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
        designations: Default::default(),
        reviewed_adapters: Default::default(),
    })
    .await
    .unwrap();
    let entries = custodian.ledger(handle, 0).await.unwrap();
    entries
        .into_iter()
        .map(|entry| entry.statement.event)
        .collect()
}

/// §13.5, §4.3: a member is removed while its custodian imports what somebody deposited for it. It
/// is told of the secret in no space, so its custodian does not keep it either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_members_custodian_loses_what_was_deposited_for_it() {
    let (mut pair, _) = paired("", 0, false).await;
    pair.bob_joins().await;
    let (bob, _) = pair.people[1];
    let role = serde_json::json!({
        "space": pair.space,
        "role": "boxes",
        "if_generation": 0,
        // PRD §13.8: a link at L1 takes `declassify` as well.
        "rights": ["link:create:L1", "declassify", "secret:create"],
        "constraints": [],
        "holders": [bob],
        "parents": [],
        "expires": null,
        "reason": "takes deposits for the team",
    })
    .to_string();
    let (status, reply) = pair
        .alice
        .cli(&["role", "create", "--args", &role], None)
        .await;
    assert_eq!(status.code(), Some(8), "{reply}");
    until("Bob may create secrets", || {
        pair.may(bob, "secret:create", &pair.bob)
    })
    .await;
    // His custodian holds an import for a while before his daemon takes it for the space.
    pair.bob
        .restart_with_failpoints("secret.deposit.imported=sleep(20000)")
        .await;
    up(&pair.bob, &pair.remote).await;
    let url = secret_box(&pair, &pair.bob, bob).await;

    // PRD §7.11: as strong as the box declares, or his custodian refuses it for its `Q_L`.
    let secret = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(b"a credential for Bob"));
    // The command checks the box itself, against the log its person's installation trusts.
    let state = pair.alice.state.path().to_str().unwrap();
    let args = ["--state-dir", state, "link", "post", &url];
    let post = pair.alice.cli(&args, Some(secret.as_bytes()));
    let removal = async {
        until("Bob's custodian is given the secret", || async {
            !deposited(&pair.bob).is_empty()
        })
        .await;
        let handle = deposited(&pair.bob)[0];
        tokio::time::sleep(Duration::from_secs(5)).await;
        let target = RemoveRequest {
            space: pair.space,
            principal: bob,
            since: None,
            device: None,
        };
        completed(pair.alice.call::<ops::SpaceRemove>(&target).await);
        until("Bob's daemon gives the secret up", || async {
            deposited(&pair.bob).is_empty()
        })
        .await;
        handle
    };
    let ((_, answer), handle) = tokio::join!(post, removal);
    assert_ne!(answer["reply"]["status"], "completed", "{answer}");
    drop(pair.bob.process.take());
    let events = custodian_ledger(pair.bob.state.path(), handle).await;
    assert!(
        matches!(events.last(), Some(rtk_custodian::LedgerEvent::Burn)),
        "{events:?}"
    );
}

/// Everything an installation keeps, without the sockets and what its last run captured.
fn copy_state(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let (kind, target) = (entry.file_type().unwrap(), to.join(entry.file_name()));
        if kind.is_dir() {
            copy_state(&entry.path(), &target);
        } else if kind.is_file() {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// §3.9. The shipped custodian has one operator-run verifier.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bootstrap_verifier_names_the_unavailable_guarantees() {
    let pair = pair().await;
    let parameter = rtk_types::Param::VQuorum;
    let report = completed(
        pair.alice
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Bound(parameter),
                diagram: false,
            })
            .await,
    );
    let ids = report
        .bounds
        .iter()
        .map(|bound| {
            assert_eq!(bound.parameter, Some(parameter));
            bound.condition.split_once(" — ").unwrap().0
        })
        .collect::<std::collections::BTreeSet<_>>();
    let answer = completed(
        pair.alice
            .call::<ops::SecurityAnswer>(&SecurityQuestion::Guarantee {
                space: pair.space,
                guarantee: None,
            })
            .await,
    );
    let rtk_labels::TypedAnswer::Guarantee(answer) = answer.answer() else {
        panic!("expected guarantee answer")
    };
    let expected = ["secrets-budgets", "secrets-opacity-veiled"];
    assert_eq!(ids, expected.into());
    for id in expected {
        let line = answer.guarantees.iter().find(|line| line.id == id).unwrap();
        assert_eq!(line.in_force, Some(false));
        assert_eq!(line.conditions["bound:v-quorum"], Some(false));
    }
}

/// What happened while a daemon was off reaches the person when it is on again: that a message of
/// theirs arrived (PRD §9.2), and that they were removed from the space, by whom (§4.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_that_was_off_tells_what_arrived_and_who_removed_it() {
    let mut pair = pair().await;
    pair.bob_joins().await;
    drop(pair.bob.process.take());
    pair.alice_says("before Alice goes", 100).await;
    pair.reads(&pair.alice, "before Alice goes").await;
    drop(pair.alice.process.take());

    pair.bob.restart().await;
    up(&pair.bob, &pair.remote).await;
    pair.bob_reads("before Alice goes").await;
    // His daemon reports what it read within its next pass. Nobody is there who could show it.
    tokio::time::sleep(Duration::from_secs(5)).await;
    drop(pair.bob.process.take());

    pair.alice.restart().await;
    up(&pair.alice, &pair.remote).await;
    let message = pair
        .message(&pair.alice, "before Alice goes")
        .await
        .unwrap();
    let ask = ExplainRequest {
        target: ExplainTarget::Message(message),
        diagram: false,
    };
    until("Alice learns that Bob's device has it", || async {
        let told = completed(pair.alice.call::<ops::Explain>(&ask).await);
        told.receipts.iter().any(|receipt| {
            receipt.kind == "delivered-to-endpoint" && receipt.device == pair.people[1].1
        })
    })
    .await;

    let gone = RemoveRequest {
        space: pair.space,
        principal: pair.people[1].0,
        since: None,
        device: None,
    };
    completed(pair.alice.call::<ops::SpaceRemove>(&gone).await);
    pair.bob.restart().await;
    up(&pair.bob, &pair.remote).await;
    until("Bob's daemon tells of the removal", || async {
        let status = completed(pair.bob.call::<ops::DaemonStatus>(&Empty {}).await);
        status.removals.iter().any(|removed| {
            removed.space == pair.space
                && removed.removal.signed
                && removed.removal.by == Some(pair.people[0].0)
        })
    })
    .await;
    let view = pair.view(&pair.bob).await;
    assert!(view.removed);
    assert!(view.removal.unwrap().meaning.contains("signed that"));
}

/// PRD §4.6 step 1: an epoch that commits still waiting for the device explain is no sign of a
/// restore. Bob's daemon is off for a night in which somebody joins and leaves, a role changes and
/// Alice writes. It starts and goes on: it reads what was written that night, which a device
/// readmitted with a fresh leaf could not, and no space has to take it back. An older copy of its
/// whole state is still found out, with another such night waiting for it at the same time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_off_overnight_goes_on_and_an_older_copy_of_it_is_readmitted() {
    let (mut pair, others) = pair_and(1).await;
    let [carol] = &others[..] else { unreachable!() };
    pair.bob_joins().await;
    pair.alice_says("before the night", 100).await;
    pair.bob_reads("before the night").await;
    drop(pair.bob.process.take());
    let older = tempfile::tempdir().unwrap();
    copy_state(pair.bob.state.path(), older.path());

    pair.a_night_without_bob(carol, 1).await;
    pair.bob.restart().await;
    up(&pair.bob, &pair.remote).await;
    assert!(pair.rejoining(&pair.bob).await.is_empty());
    pair.bob_reads("written in night 1").await;
    let bob = pair.people[1].0;
    until("Bob's new role reached him", || async {
        pair.may(bob, "wake:urgent", &pair.bob).await
    })
    .await;
    pair.alice_says("in the morning", 101).await;
    pair.bob_reads("in the morning").await;
    pair.says(&pair.bob, "from Bob", 103).await;
    pair.reads(&pair.alice, "from Bob").await;
    assert!(pair.rejoining(&pair.bob).await.is_empty());

    // His disk comes back from before that night, keys and counters with it.
    drop(pair.bob.process.take());
    pair.a_night_without_bob(carol, 2).await;
    copy_state(older.path(), pair.bob.state.path());
    pair.bob.restart().await;
    up(&pair.bob, &pair.remote).await;
    until("Alice's daemon readmits him", || async {
        pair.rejoining(&pair.bob).await.is_empty()
    })
    .await;
    pair.alice_says("after the restore", 102).await;
    pair.bob_reads("after the restore").await;
    // His fresh leaf opens nothing from before it: had he passed for a device that was merely off,
    // he would have read this.
    assert!(!pair.has(&pair.bob, "written in night 2").await);
}

/// PRD §5. Same provision, join and two-way conversation with each live binding
/// as the only one the broker will serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemons_deliver_over_wss_long_poll_and_events() {
    for faults in [
        "broker.block_hello=error",
        "broker.block_upgrade=error",
        "broker.block_upgrade=error,broker.block_poll=error",
    ] {
        let (pair, _) = transport_pair("", 0, true, Some(faults), Confidentiality::Sealed).await;
        pair.bob_joins().await;
        assert_eq!(
            pair.alice_says("a question", 71).await,
            Outcome::DurablyQueued
        );
        pair.bob_reads("a question").await;
        assert_eq!(
            pair.says(&pair.bob, "an answer", 72).await,
            Outcome::DurablyQueued
        );
        pair.reads(&pair.alice, "an answer").await;
        for (viewer, own) in [
            (&pair.alice, pair.people[0].1),
            (&pair.bob, pair.people[1].1),
        ] {
            let view = pair.view(viewer).await;
            for (principal, device) in pair.people {
                let member = view
                    .member_classes
                    .iter()
                    .find(|row| row.device == device)
                    .unwrap();
                assert_eq!(member.principal, principal);
                assert_eq!(member.endpoint_reach, rtk_types::ReachClass::R3);
                let row = serde_json::to_value(member).unwrap();
                assert_eq!(row["comparison"].is_string(), device != own);
            }
        }
    }
}

fn scan_symbol(image: &std::path::Path) -> Vec<u8> {
    let scan = std::process::Command::new("zbarimg")
        // A dense QR can also look like a linear barcode to a multi-format scanner.
        .args(["--quiet", "--raw", "-Sdisable", "-Sqrcode.enable"])
        .arg(image)
        .output()
        .expect("QR integration test requires zbarimg (zbar-tools)");
    assert!(scan.status.success(), "{scan:?}");
    scan.stdout
}

/// Rasterize every terminal symbol for the same independent reader as the SVGs.
fn scan_terminal(output: &str, directory: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut lines = output.lines().peekable();
    let mut paths = Vec::new();
    while let Some(name) = lines.next() {
        let mut rows = Vec::new();
        while let Some(line) = lines.next_if(|line| line.starts_with("\x1b[30;107m")) {
            rows.push(
                line.strip_prefix("\x1b[30;107m")
                    .unwrap()
                    .strip_suffix("\x1b[0m")
                    .unwrap(),
            );
        }
        assert!(!rows.is_empty(), "{output}");
        let width = rows[0].chars().count() * 6;
        let mut pixels = format!("P5\n{width} {}\n255\n", rows.len() * 12).into_bytes();
        for row in rows {
            for half in ['▀', '▄'] {
                let line: Vec<u8> = row
                    .chars()
                    .flat_map(|c| [if c == '█' || c == half { 0 } else { 255 }; 6])
                    .collect();
                assert_eq!(line.len(), width);
                pixels.extend(line.repeat(6));
            }
        }
        let image = directory.join("terminal.pgm");
        std::fs::write(&image, pixels).unwrap();
        let scan = scan_symbol(&image);
        let payload = scan.trim_ascii_end().strip_prefix(b"RTK1:").unwrap();
        let part = data_encoding::BASE64URL_NOPAD.decode(payload).unwrap();
        let decoded = rtk_proto::QrPart::decode(&part).unwrap();
        let sequence = name
            .strip_prefix("sequence-")
            .unwrap()
            .split_once("-part-")
            .unwrap()
            .0
            .parse::<usize>()
            .unwrap();
        assert_eq!(
            name,
            format!(
                "sequence-{sequence:06}-part-{:03}-of-{:03}",
                decoded.index() + 1,
                decoded.total()
            )
        );
        let path = directory.join(format!("{name}.txt"));
        std::fs::write(&path, scan).unwrap();
        paths.push(path);
    }
    paths
}

async fn receive_export(
    bob: &Daemon,
    requests: &[RequestSubmitRequest],
    paths: &[std::path::PathBuf],
    sequences: usize,
) {
    let reference = |input: &RequestSubmitRequest| RequestRef {
        space: input.space,
        request: input.request,
    };
    for input in requests {
        assert!(matches!(
            bob.call::<ops::RequestGet>(&reference(input)).await.reply,
            Reply::Reported {
                outcome: Outcome::NotFound,
                ..
            }
        ));
    }
    let mut consumed = 0;
    // Expand one documented filename pattern per invocation.
    for number in 1..=sequences.max(1) {
        let prefix = format!("sequence-{number:06}-part-");
        let mut import = vec!["bundle", "import", "--file"];
        import.extend(
            paths
                .iter()
                .filter(|p| {
                    sequences == 0
                        || p.file_name()
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .starts_with(&prefix)
                })
                .map(|p| p.to_str().unwrap()),
        );
        consumed += import.len() - 3;
        assert!((1..=256).contains(&(import.len() - 3)));
        let (code, reply) = bob.cli(&import, None).await;
        assert!(code.success(), "{reply}");
        let result: BundleResult = completed(serde_json::from_value(reply).unwrap());
        assert_eq!(result.rejected, 0, "{result:?}");
        assert!(
            result.accepted + result.history > 0,
            "the submitted request must travel: {result:?}"
        );
        let (code, reply) = bob.cli(&import, None).await;
        assert!(code.success(), "{reply}");
        let replay: BundleResult = completed(serde_json::from_value(reply).unwrap());
        assert_eq!(result, replay);
    }

    assert_eq!(consumed, paths.len());
    for input in requests {
        let detail = completed(bob.call::<ops::RequestGet>(&reference(input)).await);
        assert_eq!(detail.status.request, input.request);
        let Some(ReadableMessage::Readable { message }) = detail.request else {
            panic!("missing request body")
        };
        let Some(MessageContent::Request {
            request,
            operation,
            arguments,
            ..
        }) = message.content
        else {
            panic!("wrong message kind")
        };
        assert_eq!(request, Some(input.request));
        assert_eq!(operation, input.operation);
        match arguments {
            ValueView::Typed { value, .. } | ValueView::Unvalidated { value } => {
                assert_eq!(value, input.args)
            }
            ValueView::Opaque { .. } => panic!("unreadable arguments"),
        }
    }
}

/// A daemon's own road to its broker, which can be cut for good.
struct Road {
    cut: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
impl Road {
    /// The endpoint at the road's near end, which leads to `remote`.
    async fn to(remote: &str) -> (Self, String) {
        let url: http::Uri = remote.parse().unwrap();
        let far = url.authority().unwrap().to_string();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = listener.local_addr().unwrap().to_string();
        let endpoint = remote.replace(&far, &near);
        let cut = tokio_util::sync::CancellationToken::new();
        let over = cut.clone();
        let task = tokio::spawn(async move {
            let mut travellers = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (mut incoming, _) = accepted.unwrap();
                        let far = far.clone();
                        travellers.spawn(async move {
                            let mut outgoing = tokio::net::TcpStream::connect(far).await?;
                            tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await
                        });
                    }
                    _ = travellers.join_next(), if !travellers.is_empty() => {}
                    () = over.cancelled() => break,
                }
            }
            travellers.shutdown().await;
        });
        (Self { cut, task }, endpoint)
    }
    async fn cut(self) {
        self.cut.cancel();
        self.task.await.unwrap();
    }
}

/// How an export leaves Alice's machine.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Export {
    Files,
    Images,
    Terminal,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_bundle_export_and_import_preserve_files_and_replay_progress() {
    cli_bundle_round_trip(Confidentiality::Sealed).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_bundle_transparent_files_and_scanned_codes_hide_request_arguments() {
    cli_bundle_round_trip(Confidentiality::Transparent).await;
}

async fn cli_bundle_round_trip(confidentiality: Confidentiality) {
    use std::os::unix::fs::PermissionsExt;
    support::binary("rtk-cli", "rtk").await;
    let (mut pair, _) = transport_pair(
        "\n[operational]\nbundle-max-items=1\n",
        0,
        true,
        None,
        confidentiality,
    )
    .await;
    let (road, near) = Road::to(&pair.remote).await;
    let provision = pair.bob.state.path().join("remote-broker.rce");
    let mut provision: rtkd_core::endpoint::RemoteBrokerProvision =
        rtk_codec::from_slice(&std::fs::read(provision).unwrap()).unwrap();
    provision.endpoint = near.clone();
    pair.bob.provision_remote(&provision);
    if confidentiality == Confidentiality::Transparent {
        // F3 limits the agents' standing admission to sealed groups. A person
        // reads the host disclosure and confirms the invitation (§6.2).
        let key = provisioned::device_key(&mut pair.bob).await;
        let device = up(&pair.bob, &near).await.device;
        let accept = async {
            let invitation = async || {
                let view = completed(pair.bob.call::<ops::AirlockList>(&Empty {}).await);
                view.held.into_iter().find(|item| item.space == pair.space)
            };
            until("the transparent invitation arrives", || async {
                invitation().await.is_some()
            })
            .await;
            let held = invitation().await.unwrap();
            assert_eq!(held.confidentiality, Confidentiality::Transparent);
            let (_, _, confirmation) =
                provisioned::confirmed(&pair.bob, &key, device, held.proposal).await;
            let request = ConfirmRequest {
                proposal: held.proposal,
                confirmation: Some(confirmation),
                secret_grants: vec![],
            };
            let result = pair.bob.call::<ops::Confirm>(&request).await;
            assert!(matches!(
                result.reply,
                Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
            ));
        };
        tokio::join!(pair.bob_joins(), accept);
    } else {
        pair.bob.restart().await;
        up(&pair.bob, &near).await;
        pair.bob_joins().await;
    }
    pair.alice_says("before export", 190).await;
    pair.bob_reads("before export").await;
    let read = pair.message(&pair.bob, "before export").await.unwrap();
    let mut after = read.seq.0.to_string();
    let daemon = &pair.alice;
    let threads = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(pair.space),
                ..Default::default()
            })
            .await,
    );
    // From here on nothing but the exports reaches Bob. His daemon keeps running: one that starts
    // uses its keys only once its broker confirmed that they are no older copy (PRD §4.6).
    road.cut().await;
    let root = tempfile::tempdir().unwrap();
    let space = pair.space.to_string();
    for (number, form) in (0u8..).zip([Export::Files, Export::Images, Export::Terminal]) {
        let mut requests = Vec::new();
        for tag in [193 + 4 * number, 195 + 4 * number] {
            let input = RequestSubmitRequest {
                budget_claim: None,
                role: None,
                independently_reproducible_evidence: false,
                space: pair.space,
                thread: threads.items[0].thread,
                request: RequestId::from_bytes([tag; 16]),
                operation: "send".into(),
                args: serde_json::json!({"text":format!("work {tag}")}),
                capability_ref: None,
                parent_request: None,
                deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                    .saturating_add(DurationMs::from_mins(10)),
                wake: rtk_types::WakeLevel::None,
                targets: vec![],
                idempotency_key: RequestId::from_bytes([tag + 1; 16]),
            };
            completed(daemon.call::<ops::RequestSubmit>(&input).await);
            requests.push(input);
        }
        let dir = root.path().join(format!("export-{number}"));
        let mut args = vec!["bundle", "export", "--space", &space, "--after", &after];
        if form != Export::Files {
            args.push("--qr");
        }
        let (paths, sequences) = if form == Export::Terminal {
            let (code, printed) = daemon.cli_human(&args).await;
            assert!(code.success(), "{printed}");
            assert!(printed.starts_with("sequence-000001-part-001-of-"));
            assert!(
                printed
                    .lines()
                    .any(|line| line.starts_with("sequence-000002-part-001-of-"))
            );
            (scan_terminal(&printed, root.path()), 2)
        } else {
            args.extend(["--output-dir", dir.to_str().unwrap()]);
            let (code, result) = daemon.cli(&args, None).await;
            assert!(code.success(), "{result}");
            let page: Page<CompletedTransfer> = completed(serde_json::from_value(result).unwrap());
            assert!(page.next_cursor.is_none());
            let transfers = page.items;
            assert!(!transfers.is_empty());
            let mut paths: Vec<_> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|p| p.extension().is_some_and(|ext| ext == "rtk"))
                .collect();
            paths.sort();
            assert_eq!(paths.len(), transfers.len());
            let mut sequences = Vec::new();
            for (index, (path, t)) in paths.iter().zip(&transfers).enumerate() {
                let metadata = std::fs::metadata(path).unwrap();
                assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
                assert_eq!(metadata.len(), t.size);
                if form == Export::Images {
                    let part = rtk_proto::QrPart::decode(&std::fs::read(path).unwrap()).unwrap();
                    if sequences.last() != Some(&part.sequence()) {
                        sequences.push(part.sequence());
                        assert_eq!(part.index(), 0);
                    }
                    assert_eq!(
                        path,
                        &dir.join(format!(
                            "sequence-{:06}-part-{:03}-of-{:03}.rtk",
                            sequences.len(),
                            part.index() + 1,
                            part.total()
                        ))
                    );
                } else {
                    assert_eq!(path, &dir.join(format!("{:06}.rtk", index + 1)));
                }
            }
            let original = std::fs::read(&paths[0]).unwrap();
            assert!(!original.windows(4).any(|w| w == b"work"));
            assert!(!daemon.cli(&args, None).await.0.success());
            assert_eq!(std::fs::read(&paths[0]).unwrap(), original);
            if form == Export::Images {
                assert_eq!(sequences.len(), 2, "the export must split");
                paths = paths.iter().map(|path| scan_image(path)).collect();
            }
            (paths, sequences.len())
        };
        let mut carried = Vec::new();
        for path in &paths {
            let bytes = std::fs::read(path).unwrap();
            if form == Export::Files {
                carried.extend(bytes);
            } else {
                let scan = bytes.trim_ascii_end().strip_prefix(b"RTK1:").unwrap();
                let part = data_encoding::BASE64URL_NOPAD.decode(scan).unwrap();
                carried.extend_from_slice(rtk_proto::QrPart::decode(&part).unwrap().data());
            }
        }
        for input in &requests {
            let words = input.args["text"].as_str().unwrap().as_bytes();
            assert!(!carried.windows(words.len()).any(|window| window == words));
        }
        receive_export(&pair.bob, &requests, &paths, sequences).await;
        let last = RequestRef {
            space: pair.space,
            request: requests[1].request,
        };
        let taken = completed(pair.bob.call::<ops::RequestGet>(&last).await);
        let Some(ReadableMessage::Readable { message }) = taken.request else {
            panic!("missing request body")
        };
        after = message.message.seq.0.to_string();
    }

    // Bob is still disconnected. Only the connected importer can carry this
    // send to the real sequencer, which verifies Bob's original signature.
    if confidentiality == Confidentiality::Transparent {
        let words = "outbound from the disconnected member";
        assert_eq!(
            pair.says(&pair.bob, words, 220).await,
            Outcome::DurablyQueued
        );
        let dir = root.path().join("outbound");
        let args = [
            "bundle",
            "export",
            "--space",
            &space,
            "--after",
            &after,
            "--include-outbox",
            "--output-dir",
            dir.to_str().unwrap(),
        ];
        let (code, reply) = pair.bob.cli(&args, None).await;
        assert!(code.success(), "{reply}");
        let files: Page<CompletedTransfer> = completed(serde_json::from_value(reply).unwrap());
        assert!(!files.items.is_empty());
        assert!(!pair.has(daemon, words).await);
        for index in 1..=files.items.len() {
            let path = dir.join(format!("{index:06}.rtk"));
            let bytes = std::fs::read(&path).unwrap();
            assert!(!bytes.windows(words.len()).any(|w| w == words.as_bytes()));
            let (code, reply) = daemon
                .cli(
                    &["bundle", "import", "--file", path.to_str().unwrap()],
                    None,
                )
                .await;
            assert!(code.success(), "{reply}");
            let imported: BundleResult = completed(serde_json::from_value(reply).unwrap());
            assert_eq!(imported.rejected, 0, "{imported:?}");
        }
        pair.reads(daemon, words).await;
    }
}

impl Pair {
    async fn wake_role(
        &self,
        principal: PrincipalId,
        rights: &[&str],
        constraints: Vec<rtk_policy::Constraint>,
    ) {
        let role = RoleWriteRequest {
            space: self.space,
            role: "caller".into(),
            if_generation: rtk_types::Generation(0),
            rights: rights
                .iter()
                .map(|r| rtk_policy::Right::new(*r).unwrap())
                .collect(),
            constraints,
            holders: vec![principal],
            parents: vec![],
            expires: None,
            reason: "call the team".into(),
            stop: vec![],
        };
        let response = self.alice.call::<ops::RoleCreate>(&role).await;
        assert_eq!(
            response.reply.outcome(),
            Some(&Outcome::DurablyQueued),
            "{response:?}"
        );
    }

    async fn send_wake(&self, key: u8, limited: bool, wake: rtk_types::WakeLevel) -> SendResult {
        let request = MessageSendRequest {
            space: self.space,
            thread: None,
            text: format!("wake {key}"),
            idempotency_key: RequestId::from_bytes([key; 16]),
            automatic: None,
            reply_to: None,
            quote: None,
            mentions: vec![],
            role_mentions: vec![],
            refs: vec![],
            attachments: vec![],
            retention: None,
            derivative_policy: None,
            wake,
            wake_targets: vec![self.people[1].0],
            burn: limited.then(|| MessageBurnChoice {
                request: None,
                triggers: vec![rtk_types::BurnTrigger::ViewOnce],
                hide_until_floor: true,
            }),
        };
        let MessageSendResult::Accepted(sent) =
            completed(self.alice.call::<ops::MessageSend>(&request).await)
        else {
            panic!("wake send was queued")
        };
        sent
    }

    async fn wake_bob(&self, key: u8, limited: bool) -> rtk_types::MessageRef {
        let sent = self
            .send_wake(key, limited, rtk_types::WakeLevel::Normal)
            .await;
        assert_eq!(sent.granted, rtk_types::WakeLevel::Normal);
        let ask = ExplainRequest {
            target: ExplainTarget::Message(sent.message),
            diagram: false,
        };
        until("the recipient validated the wake", || async {
            completed(self.alice.call::<ops::Explain>(&ask).await)
                .receipts
                .iter()
                .any(|r| r.kind == "validated" && r.device == self.people[1].1)
        })
        .await;
        sent.message
    }
}

/// A hook takes a wake without opening its one view. Reading it after restarting the real
/// daemon still leaves the other paid-for slot available to a second hook (§8.4, §11.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_payment_survives_a_daemon_restart_before_the_view() {
    let mut pair = pair().await;
    pair.bob_joins().await;
    pair.wake_role(
        pair.people[0].0,
        &["send"],
        vec![rtk_policy::Constraint::WakeBudget(2)],
    )
    .await;
    let first = pair.wake_bob(101, true).await;
    let hook = InboxHookRequest {
        event: HookEvent::UserPromptSubmit,
        stop_hook_active: false,
    };
    let told = completed(pair.bob.call::<ops::InboxHook>(&hook).await);
    assert!(told.named.contains(&first), "{told:?}");
    pair.bob.restart().await;
    up(&pair.bob, &pair.remote).await;
    let view = completed(
        pair.bob
            .call::<ops::MessageRead>(&MessageRequest { message: first })
            .await,
    );
    assert_eq!(view.text.as_deref(), Some("wake 101"));
    tokio::time::sleep(Duration::from_secs(3)).await;
    let second = pair.wake_bob(102, false).await;
    completed(pair.bob.call::<ops::InboxHook>(&hook).await);
    let ask = ExplainRequest {
        target: ExplainTarget::Message(second),
        diagram: false,
    };
    let trace = completed(pair.bob.call::<ops::Explain>(&ask).await);
    assert!(
        trace
            .receipts
            .iter()
            .any(|r| r.tier == Some(rtk_types::WakeTier::B)),
        "{trace:?}"
    );
}

/// A lender can issue and withdraw but cannot publish the header rights. The administrator
/// is away during both changes and returns between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_lender_gets_the_reference_and_knows_who_publishes() {
    let mut pair = pair().await;
    pair.bob_joins().await;
    let [(alice, _), (bob, _)] = pair.people;
    pair.wake_role(bob, &["grant:issue", "wake:urgent"], vec![])
        .await;
    until("the lender may issue", || async {
        pair.may(bob, "grant:issue", &pair.bob).await
    })
    .await;
    drop(pair.alice.process.take());
    let issue = GrantRequest {
        space: pair.space,
        principal: alice,
        rights: vec![rtk_policy::Right::new("wake:urgent").unwrap()],
        expiry: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(DurationMs::from_mins(20)),
        delegable: false,
        thread: None,
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let reply = loop {
        assert!(std::time::Instant::now() < deadline);
        let reply = pair.bob.call::<ops::GrantIssue>(&issue).await.reply;
        if reply.outcome() != Some(&Outcome::Fenced) {
            break reply;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let (grant, waiting) = match reply {
        Reply::Completed { result } => (result, false),
        Reply::Reported {
            result: Some(result),
            outcome: Outcome::DurablyQueued,
            reason: Some(reason),
            ..
        } => (
            result,
            reason.contains("editor") && reason.contains("administrator"),
        ),
        other => panic!("{other:?}"),
    };
    pair.alice.restart().await;
    up(&pair.alice, &pair.remote).await;
    until("the grant reached the holder", || async {
        pair.may(alice, "wake:urgent", &pair.alice).await
    })
    .await;
    // Observe publication at the server before disconnecting the only publisher.
    let mut granted = false;
    for key in 110..126 {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let sent = pair
            .send_wake(key, false, rtk_types::WakeLevel::Urgent)
            .await;
        if sent.granted == rtk_types::WakeLevel::Urgent {
            granted = true;
            break;
        }
    }
    assert!(granted, "the administrator published the borrowed right");
    drop(pair.alice.process.take());
    let reply = pair
        .bob
        .call::<ops::GrantRevoke>(&GrantRevokeRequest {
            space: pair.space,
            capability_ref: grant.capability_ref,
        })
        .await
        .reply;
    let Reply::Reported {
        reason: Some(reason),
        ..
    } = reply
    else {
        panic!("{reply:?}")
    };
    assert!(
        reason.contains("editor") && reason.contains("administrator") && reason.contains("device"),
        "{reason}"
    );
    assert!(waiting);
    assert!(!pair.may(alice, "wake:urgent", &pair.bob).await);
}

/// What an independent reader finds in the image beside the exported part at `path`, as a file.
fn scan_image(path: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let svg = path.with_extension("svg");
    assert_eq!(
        std::fs::metadata(&svg).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let png = path.with_extension("png");
    let converted = std::process::Command::new("rsvg-convert")
        .arg("--output")
        .arg(&png)
        .arg(&svg)
        .output()
        .expect("QR integration test requires rsvg-convert (librsvg2-bin)");
    assert!(converted.status.success(), "{converted:?}");
    let scan = scan_symbol(&png);
    let raw = std::fs::read(path).unwrap();
    let expected = format!("RTK1:{}", data_encoding::BASE64URL_NOPAD.encode(&raw));
    assert_eq!(scan.trim_ascii_end(), expected.as_bytes());
    let text = path.with_extension("txt");
    std::fs::write(&text, scan).unwrap();
    text
}

/// §7.7. No age policy or queued content is needed to request an exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checkpoint_asks_the_other_daemon_for_a_comparison() {
    let pair = pair().await;
    pair.bob_joins().await;
    let request = serde_json::to_string(&CheckpointRequest { space: pair.space }).unwrap();
    let (status, output) = pair
        .alice
        .cli_human(&["checkpoint", "--args", &request])
        .await;
    assert!(status.success(), "{output}");
    assert!(output.contains("Safety number "));
    for (viewer, peer) in [
        (&pair.alice, pair.people[1].1),
        (&pair.bob, pair.people[0].1),
    ] {
        until("both devices received a signed peer view", || async {
            pair.view(viewer)
                .await
                .member_classes
                .iter()
                .any(|row| row.device == peer && row.comparison == Some(VerificationView::Verified))
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_budgeted_request_reaches_the_other_daemon_and_binds_the_retry_key() {
    use rtk_delivery::{BudgetCommand, BudgetId, BudgetMode, CredentialControl};
    let pair = pair().await;
    pair.bob_joins().await;
    let space = pair.space;
    let [(payer, _), (recipient, _)] = pair.people;
    let ledger = "42".repeat(16);
    let right = rtk_policy::Right::new(format!("spend:{ledger}")).unwrap();
    let role = RoleWriteRequest {
        space,
        role: "payers".into(),
        if_generation: rtk_types::Generation(0),
        rights: vec![right.clone()],
        constraints: vec![],
        holders: vec![payer],
        parents: vec![],
        expires: None,
        reason: "fund shared work".into(),
        stop: vec![],
    };
    let change = pair.alice.call::<ops::RoleCreate>(&role).await;
    assert!(
        matches!(
            change.reply,
            Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            } | Reply::Completed { .. }
        ),
        "{change:?}"
    );
    until("the recipient knows the spending right", || async {
        completed(
            pair.bob
                .call::<ops::AuthorityGet>(&AuthorityRequest {
                    space,
                    principal: payer,
                    operation: None,
                    thread: None,
                })
                .await,
        )
        .rights
        .contains(&right)
    })
    .await;
    let parent = BudgetId([65; 16]);
    for command in [
        BudgetCommand::Create {
            ledger: parent,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 30,
            concurrency: 1,
        },
        BudgetCommand::AllocateSpace {
            parent,
            child: BudgetId([66; 16]),
            space,
            amount: 20,
            concurrency: 1,
        },
    ] {
        completed(
            pair.alice
                .call::<ops::BudgetApply>(&BudgetRequest {
                    command: Rce::new(&command).unwrap(),
                })
                .await,
        );
    }
    let thread = completed(
        pair.alice
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                ..Default::default()
            })
            .await,
    )
    .items[0]
        .thread;
    let request = RequestId::from_bytes([81; 16]);
    let mut input = RequestSubmitRequest {
        role: None,
        budget_claim: Some(RequestBudget { ledger, amount: 15 }),
        independently_reproducible_evidence: false,
        space,
        thread,
        request,
        operation: "send".into(),
        args: serde_json::json!({"text":"work"}),
        capability_ref: None,
        parent_request: None,
        deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(DurationMs::from_mins(10)),
        wake: rtk_types::WakeLevel::None,
        targets: vec![recipient],
        idempotency_key: RequestId::from_bytes([82; 16]),
    };
    let arguments = serde_json::to_string(&input).unwrap();
    let (status, reply) = pair
        .alice
        .cli(&["request", "submit", "--args", &arguments], None)
        .await;
    assert!(status.success(), "{reply}");
    until("the paid request is available to the recipient", || async {
        matches!(pair.bob.call::<ops::RequestGet>(&RequestRef {space, request}).await.reply,
            Reply::Completed {result} if result.status.request == request)
    })
    .await;
    let explained = completed(
        pair.bob
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Request(request),
                diagram: false,
            })
            .await,
    );
    assert_eq!(explained.budgets[0].reserved, 15);
    assert!(
        explained.budgets[0]
            .assurance
            .contains("advisory, no bound")
    );
    completed(pair.alice.call::<ops::RequestSubmit>(&input).await);
    for changed in [
        Some(RequestBudget {
            ledger: "42".repeat(16),
            amount: 14,
        }),
        Some(RequestBudget {
            ledger: "43".repeat(16),
            amount: 15,
        }),
        None,
    ] {
        input.budget_claim = changed;
        assert!(matches!(
            pair.alice.call::<ops::RequestSubmit>(&input).await.reply,
            Reply::Reported {
                outcome: Outcome::CasConflict,
                ..
            }
        ));
    }
}
