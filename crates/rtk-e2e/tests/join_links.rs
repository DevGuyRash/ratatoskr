//! Joining by link through the shipped `rtkd` and `rtk` (PRD §13.5, §13.8, §3.5). Two daemons of
//! one org share a broker and know nothing of each other. The creator makes a link, the other
//! side redeems the URL, both compare a code, and the newcomer is a guest: it sends in the named
//! thread and nowhere else, until the link is revoked with its guests. An enrollment link makes
//! a machine without an identity a principal of the org: an agent, or a person whose first device
//! it is.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtkd-core/tests/support/passkey.rs"]
mod passkey;
#[path = "../../rtkd-core/tests/support/passkey_enrollment.rs"]
mod passkey_enrollment;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::{Backend, Env};
use provisioned::{confirmed, device_key, strangers};
use rtk_api::{
    dto::{CryptoProfile, *},
    ops,
};
use rtk_types::*;
use serde_json::{Value, json};
use support::{Daemon, completed};

const PATIENCE: std::time::Duration = std::time::Duration::from_secs(90);

async fn until<T>(what: &str, mut check: impl AsyncFnMut() -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        if let Some(value) = check().await {
            return value;
        }
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// `rtk --json …`, which must complete.
async fn rtk(daemon: &Daemon, args: &[&str]) -> Value {
    let (status, reply) = daemon.cli(args, None).await;
    assert!(status.success(), "rtk {args:?}: {reply}");
    reply["reply"]["result"].clone()
}

/// What `rtk link get` shows of `link`, once the daemon has its session again after a start.
async fn link_seen(daemon: &Daemon, link: &str) -> Option<Value> {
    let (status, reply) = daemon.cli(&["link", "get", link], None).await;
    status.success().then(|| reply["reply"]["result"].clone())
}

fn message(space: SpaceId, thread: Option<ThreadId>, text: &str, key: u8) -> MessageSendRequest {
    MessageSendRequest {
        space,
        thread,
        text: text.into(),
        idempotency_key: RequestId::from_bytes([key; 16]),
        reply_to: None,
        automatic: None,
        quote: None,
        mentions: Vec::new(),
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: Vec::new(),
        attachments: Vec::new(),
        wake: WakeLevel::None,
        wake_targets: Vec::new(),
        retention: None,
        burn: None,
        derivative_policy: None,
    }
}

/// A private team space of `host`'s.
async fn team(host: &Daemon) -> SpaceId {
    completed(
        host.call::<ops::SpaceCreate>(&SpaceCreateRequest {
            external_rejoin: false,
            name: "workshop".into(),
            template: "template.team".parse().unwrap(),
            confidentiality: Confidentiality::Sealed,
            discoverability: Discoverability::Private,
            required_capabilities: vec![],
            required_proven: Vec::new(),
            keep_little: false,
            default_burn: None,
            retention: None,
            policy: None,
            profile: CryptoProfile::Standard,
            history_policy: HistoryPolicy::None,
            archive_custodians: vec![],
            witnesses: None,
            kt_max_staleness: None,
            verified_within: None,
        })
        .await,
    )
    .space
}

async fn inbox_has(daemon: &Daemon, space: SpaceId, text: &str) {
    until(text, async || {
        let found = daemon
            .call::<ops::MessageSearch>(&SearchRequest {
                space: Some(space),
                query: text.into(),
                page: PageRequest {
                    space: None,
                    cursor: None,
                    limit: 16,
                },
            })
            .await;
        match found.reply {
            Reply::Completed { result } => result
                .items
                .iter()
                .any(|item| item.text.as_deref() == Some(text))
                .then_some(()),
            _ => None,
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_lets_a_stranger_in_as_a_guest_after_both_sides_compared_the_code() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (mut daemons, _broker, remote) = strangers(&env, &["", ""]).await;
    let mut guest = daemons.remove(1);
    let mut host = daemons.remove(0);
    let key = device_key(&mut host).await;
    let mut people = Vec::new();
    for daemon in [&host, &guest] {
        let up = UpRequest {
            broker: Some(remote.clone()),
            display_name: None,
        };
        people.push(completed(daemon.call::<ops::Up>(&up).await));
    }
    let space = team(&host).await;
    let thread = completed(
        host.call::<ops::ThreadCreate>(&ThreadCreateRequest {
            default_burn: None,
            space,
            title: "visitors".into(),
            retention: None,
        })
        .await,
    )
    .thread;

    let args = json!({
        "space": space, "level": "L1", "verb": "join-guest", "mode": "once",
        "messages": [], "rights": [], "gateway": null, "approval": null, "shortener": null,
        "expiry": host_time().saturating_add(DurationMs::from_mins(30)),
        "join": {"threads": [thread], "approve_on_redeem": true},
    });
    let created = rtk(&host, &["link", "create", "--args", &args.to_string()]).await;
    let link = created["link"].as_str().unwrap().to_owned();
    let url = created["share_url"].as_str().unwrap().to_owned();
    let explained = rtk(&host, &["explain", "link", &link]).await;
    let declaration = explained["registration"]["declaration"].as_str().unwrap();
    assert!(declaration.contains("guest"), "{declaration}");

    // The newcomer redeems the URL and reads its code. Both daemons restart while it waits.
    let file = guest.state.path().join("captures/url");
    support::private(&file, url.as_bytes());
    let joining = rtk(&guest, &["join", &format!("@{}", file.display())]).await;
    let code = joining["code"].as_str().unwrap().to_owned();
    assert_eq!(joining["space"], json!(space));
    // Whoever joins learns whose space it is before anything is decided.
    let guest_of = &joining["guest_of"];
    assert_eq!(guest_of["space_name"], "workshop");
    assert_eq!(guest_of["creator"]["principal"], json!(people[0].principal));
    guest.restart().await;
    host.restart().await;
    // Their configuration names no broker, so neither attaches to it by itself.
    for daemon in [&host, &guest] {
        rtk(daemon, &["up", "--broker", &remote]).await;
    }
    let waiting = until("the redeemer reaches the creator", async || {
        let view = link_seen(&host, &link).await?;
        view["join"]["redeemers"].get(0).cloned()
    })
    .await;
    assert_eq!(waiting["code"], json!(code), "both sides show one code");
    assert_eq!(waiting["principal"], json!(people[1].principal));
    // The creator reads who asks, and the list says so too.
    assert_eq!(waiting["who"]["principal"], waiting["principal"]);
    assert!(waiting["who"]["org"].is_string() && waiting["who"]["kind"].is_string());
    let args = json!({"space": space, "cursor": null, "limit": 16}).to_string();
    let list = rtk(&host, &["link", "list", "--args", &args]).await;
    assert_eq!(list["items"][0]["join"]["redeemers"][0], waiting);

    confirm(&host, &key, people[0].device, &waiting).await;
    until("the guest is in the space", async || {
        let reply = guest
            .call::<ops::SpaceGet>(&SpaceRequest { space })
            .await
            .reply;
        matches!(reply, Reply::Completed { .. }).then_some(())
    })
    .await;

    // It sends in the named thread, and nowhere else.
    let sent = guest
        .call::<ops::MessageSend>(&message(space, Some(thread), "hello from outside", 1))
        .await;
    assert!(
        matches!(
            &sent.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
        ),
        "{sent:?}"
    );
    inbox_has(&host, space, "hello from outside").await;
    let refused = guest
        .call::<ops::MessageSend>(&message(space, None, "elsewhere", 2))
        .await;
    assert!(
        matches!(
            &refused.reply,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                ..
            }
        ),
        "{refused:?}"
    );
    let authority = AuthorityRequest {
        space,
        principal: people[1].principal,
        operation: Some("invite".into()),
        thread: None,
    };
    let authority = completed(host.call::<ops::AuthorityGet>(&authority).await);
    assert_eq!(authority.guest.unwrap().threads, [thread]);
    assert!(!authority.decision.unwrap().allowed);

    // Revoking the link alone leaves who came by it where it is.
    let revoke = json!({"link": link, "remove_guests": false}).to_string();
    rtk(&host, &["link", "revoke", "--args", &revoke]).await;
    let staying = message(space, Some(thread), "the link is gone, I am not", 3);
    let staying = guest.call::<ops::MessageSend>(&staying).await;
    assert!(
        matches!(
            &staying.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
        ),
        "{staying:?}"
    );
    inbox_has(&host, space, "the link is gone, I am not").await;

    // Revoked with its guests, the link leaves the space as it was.
    let revoke = json!({"link": link, "remove_guests": true}).to_string();
    rtk(&host, &["link", "revoke", "--args", &revoke]).await;
    until("the guest is out", async || {
        let view = rtk(
            &host,
            &["link", "get", "--args", &json!({"link": link}).to_string()],
        )
        .await;
        (view["join"]["guests"] == json!([])).then_some(())
    })
    .await;
    let mut key = 4;
    until("the guest sends nothing more", async || {
        key += 1;
        let late = message(space, Some(thread), "still here?", key);
        let late = guest.call::<ops::MessageSend>(&late).await.reply;
        matches!(late, Reply::Reported { outcome, .. } if outcome != Outcome::DurablyQueued)
            .then_some(())
    })
    .await;
}

/// The way a person takes it: one short command for the link, `rtk` for every step after, and the
/// confirmation signed for the creator's human as their other device would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_made_by_one_short_command_admits_one_and_is_ended_by_its_id() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (mut daemons, _broker, remote) = strangers(&env, &["", "", ""]).await;
    let mut late = daemons.remove(2);
    let guest = daemons.remove(1);
    let mut host = daemons.remove(0);
    let key = device_key(&mut host).await;
    let mut people = Vec::new();
    for daemon in [&host, &guest, &late] {
        let up = rtk(daemon, &["up", "--broker", &remote]).await;
        people.push(serde_json::from_value::<DeviceId>(up["device"].clone()).unwrap());
    }
    let space = team(&host).await;
    let id = space.to_string();

    // What the creator reads: the URL, who may come in by it and as what, until when, and what to
    // do when somebody redeems it.
    let (status, told) = host.cli_human(&["invite", &id, "--link"]).await;
    assert!(status.success(), "{told}");
    let url = told.lines().next().unwrap().to_owned();
    assert!(url.starts_with("https://"), "{told}");
    let link = told
        .split_once("rtk link get ")
        .and_then(|(_, rest)| rest.split('`').next())
        .unwrap()
        .to_owned();
    for said in [
        "one person",
        "guest",
        "main thread",
        "24h from now",
        "rtk join",
        "rtkd device confirm",
        "rtk link revoke",
    ] {
        assert!(told.contains(said), "{said}: {told}");
    }

    let redeem_at = |daemon: &Daemon, name: &str, url: &str| {
        let file = daemon.state.path().join("captures").join(name);
        support::private(&file, url.as_bytes());
        format!("@{}", file.display())
    };
    let redeem = |daemon: &Daemon| redeem_at(daemon, "url", &url);
    // A person is asked nothing either about a link of their own server.
    let (status, joining) = guest.cli_human(&["join", &redeem(&guest)]).await;
    assert!(status.success(), "{joining}");
    let waiting = until("the redeemer reaches the creator", async || {
        let view = rtk(&host, &["link", "get", &link]).await;
        view["join"]["redeemers"].get(0).cloned()
    })
    .await;
    let code = waiting["code"].as_str().unwrap();
    assert!(
        joining.contains(code),
        "both sides show one code: {joining}"
    );
    assert!(!joining.contains("partner link"), "{joining}");
    confirm(&host, &key, people[0], &waiting).await;
    until("the guest is in the space", async || {
        let found = guest
            .call::<ops::SpaceGet>(&SpaceRequest { space })
            .await
            .reply;
        matches!(found, Reply::Completed { .. }).then_some(())
    })
    .await;

    for (daemon, text) in [(&guest, "hello from outside"), (&host, "welcome in")] {
        // Sequenced at once or queued: what counts is that it arrives, below.
        let (_, sent) = daemon
            .cli(&["send", "--space", &id, "--text", text], None)
            .await;
        let taken = sent["reply"]["status"] == "completed";
        assert!(
            taken || sent["reply"]["outcome"] == "durably-queued",
            "{sent}"
        );
    }
    inbox_has(&host, space, "hello from outside").await;
    inbox_has(&guest, space, "welcome in").await;

    // The link admits one: whoever holds the URL afterwards is refused.
    let (status, refused) = late.cli(&["join", &redeem(&late)], None).await;
    assert!(!status.success(), "{refused}");

    // Somebody thinks better of it while the creator decides, and stays out whatever that says.
    let (status, told) = host.cli_human(&["invite", &id, "--link"]).await;
    assert!(status.success(), "{told}");
    let other = told
        .split_once("rtk link get ")
        .and_then(|(_, rest)| rest.split('`').next())
        .unwrap();
    let joining = redeem_at(&late, "second-url", told.lines().next().unwrap());
    let joining = rtk(&late, &["join", &joining]).await;
    let waiting = until("the second redeemer reaches the creator", async || {
        let view = rtk(&host, &["link", "get", other]).await;
        view["join"]["redeemers"].get(0).cloned()
    })
    .await;
    let mut asked = json!({"space": space, "request": joining["request"]});
    let seen = rtk(&late, &["request", "get", "--args", &asked.to_string()]).await;
    assert_eq!(seen["status"]["state"], "submitted");
    asked["reason"] = json!("changed my mind");
    let ended = rtk(&late, &["request", "cancel", "--args", &asked.to_string()]).await;
    assert_eq!(ended["outcome"], "not-admitted");
    confirm(&host, &key, people[0], &waiting).await;
    until("the creator said yes", async || {
        let view = rtk(&host, &["link", "get", other]).await;
        (view["join"]["redeemers"] == json!([])).then_some(())
    })
    .await;
    late.restart().await;
    rtk(&late, &["up", "--broker", &remote]).await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let found = late.call::<ops::SpaceGet>(&SpaceRequest { space }).await;
    assert!(!matches!(found.reply, Reply::Completed { .. }), "{found:?}");
    let view = rtk(&host, &["link", "get", other]).await;
    assert_eq!(view["join"]["guests"], json!([]));

    rtk(&host, &["link", "revoke", &link, "--remove-guests"]).await;
    until("the guest is out", async || {
        let view = rtk(&host, &["link", "get", &link]).await;
        (view["join"]["guests"] == json!([])).then_some(())
    })
    .await;
}

/// The creator's human compares the code and confirms exactly what is rendered, on another
/// device: `waiting` is the redeemer as `rtk link get` shows it.
async fn confirm(host: &Daemon, key: &rtk_crypto::SigningKey, device: DeviceId, waiting: &Value) {
    let proposal: ProposalId = serde_json::from_value(waiting["proposal"].clone()).unwrap();
    let (_, text, confirmation) = confirmed(host, key, device, proposal).await;
    let code = waiting["code"].as_str().unwrap();
    assert!(text.contains(code), "{text}");
    let confirm = ConfirmRequest {
        secret_grants: Vec::new(),
        confirmation: Some(confirmation),
        proposal,
    };
    let confirm = serde_json::to_string(&confirm).unwrap();
    let (_, reply) = host.cli(&["confirm", "--args", &confirm], None).await;
    assert_eq!(reply["reply"]["outcome"], "durably-queued", "{reply}");
}

/// An enrollment link of `host`'s for one `principal`, which asks to compare a code.
fn enrollment(space: SpaceId, principal: &str) -> Value {
    json!({
        "space": space, "level": "L1", "verb": "enroll", "mode": "once",
        "messages": [], "rights": [], "gateway": null, "approval": null, "shortener": null,
        "expiry": host_time().saturating_add(DurationMs::from_mins(30)),
        "enroll": {"principal": principal, "approve_on_redeem": true},
    })
}

/// A machine that holds nothing but what the operator hands out, the broker's address and trust and
/// its log's, with `url` in a private file: what
/// `rtk enroll --link` takes.
async fn new_machine(host: &Daemon, url: &str) -> (Daemon, String) {
    let state = tempfile::tempdir().unwrap();
    for file in ["remote-broker.rce", "kt-trust.rce"] {
        std::fs::copy(host.state.path().join(file), state.path().join(file)).unwrap();
    }
    let machine = Daemon::resume(state).await;
    let file = machine.state.path().join("captures/url");
    support::private(&file, url.as_bytes());
    let at = format!("@{}", file.display());
    (machine, at)
}

/// Whoever redeemed the enrollment link `link`, as its creator sees them.
async fn enrolling(host: &Daemon, link: &str) -> Value {
    let get = json!({ "link": link }).to_string();
    until("the new machine reaches the creator", async || {
        let view = rtk(host, &["link", "get", "--args", &get]).await;
        view.get("enrolling")
            .filter(|view| !view.is_null())
            .cloned()
    })
    .await
}

/// The identity the machine takes on once the link's creator let it through. It ends the daemon,
/// whose next start serves that identity.
async fn enrolled(machine: &mut Daemon, at: &str) -> rtk_proto::PrincipalCredential {
    let credential: Rce<rtk_proto::Signed<rtk_proto::PrincipalCredential>> =
        until("the link answers", async || {
            let reply = rtk(machine, &["enroll", "--link", at]).await;
            serde_json::from_value(reply["credential"].clone()).ok()
        })
        .await;
    machine.restart().await;
    credential.decode().unwrap().statement
}

/// A machine that holds nothing but the org's public trust becomes somebody by a link: it shows a
/// code, the link's creator compares it, and the machine takes on the identity the link made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrollment_link_makes_a_new_machine_a_principal_of_the_org() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let rates = "[rate]\norg_multiplier = 1\nprobationary_divisor = 4\nlink_creations = { count = 4, per_ms = 3600000 }";
    let (mut daemons, _broker, remote) = provisioned::strangers_with_rates(&env, rates).await;
    let mut host = daemons.remove(0);
    let key = device_key(&mut host).await;
    let up = UpRequest {
        broker: Some(remote),
        display_name: None,
    };
    let me = completed(host.call::<ops::Up>(&up).await);
    let args = enrollment(me.solo.space, "agent");
    // A note-to-self space is locked: no link lets anybody into anything from there (§6.11).
    let (_, locked) = host
        .cli(&["link", "create", "--args", &args.to_string()], None)
        .await;
    assert_eq!(locked["reply"]["outcome"], "policy-denied", "{locked}");
    let space = team(&host).await;
    let args = enrollment(space, "agent");
    let created = rtk(&host, &["link", "create", "--args", &args.to_string()]).await;
    let link = created["link"].as_str().unwrap().to_owned();
    let url = created["share_url"].as_str().unwrap().to_owned();

    let (mut machine, at) = new_machine(&host, &url).await;
    let seen = rtk(&machine, &["enroll", "--link", &at]).await;
    assert_eq!(seen["credential"], json!(null));
    machine.restart().await;
    let waiting = enrolling(&host, &link).await;
    assert_eq!(waiting["code"], seen["code"], "both sides show one code");
    confirm(&host, &key, me.device, &waiting).await;
    let credential = enrolled(&mut machine, &at).await;
    assert_eq!(json!(credential.principal_id), waiting["principal"]);

    // The machine started again as that principal, in no space of its creator's.
    let mine = completed(machine.call::<ops::Up>(&up).await);
    assert_eq!(mine.principal, credential.principal_id);
    let members = completed(host.call::<ops::SpaceGet>(&SpaceRequest { space }).await);
    let members = serde_json::to_string(&members).unwrap();
    assert!(
        !members.contains(&credential.principal_id.to_string()),
        "{members}"
    );

    // §13.3: the enrollment link spent one of four org slots. The new principal
    // has one slot of its own. A refusal must leave the other two for the host.
    for (who, text, allowed) in [
        (&machine, "first paste", true),
        (&machine, "above probation", false),
        (&host, "third link", true),
        (&host, "fourth link", true),
        (&host, "above org limit", false),
    ] {
        let (status, reply) = who.cli(&["paste"], Some(text.as_bytes())).await;
        let reply = &reply["reply"];
        assert_eq!(status.success(), allowed, "{text}: {}", reply["outcome"]);
        if allowed {
            assert!(reply["result"]["share_url"].is_string());
        } else {
            assert_eq!(reply["outcome"], "overloaded", "{text}");
            assert!(reply["result"]["share_url"].is_null());
            // The refusal says whether probation can be why, and who ends that.
            let why = reply["reason"].as_str().unwrap_or_default();
            assert_eq!(why.contains("is on probation"), text == "above probation");
        }
    }

    // The new principal reads that it is on probation, and the operator reads who is.
    let own = credential.principal_id.to_string();
    let command = format!("rtk enroll --end-probation {own}");
    let status = rtk(&machine, &["daemon", "status"]).await;
    let note = status["probation"]["note"].as_str().unwrap();
    assert!(note.contains(&command), "{note}");
    let on_probation = async || {
        let members = rtk(&host, &["org-root", "members"]).await;
        let members = members["items"].as_array().unwrap().clone();
        members
            .into_iter()
            .filter(|member| !member["probation"].is_null())
            .map(|member| {
                let note = member["probation"]["note"].as_str().unwrap().to_owned();
                (member["principal"].as_str().unwrap().to_owned(), note)
            })
            .collect::<Vec<_>>()
    };
    let listed = on_probation().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, own);
    assert!(listed[0].1.contains(&command));

    // The operator ends it in a ceremony, and the principal's own daemon hears of it.
    let (_, asked) = host.cli(&["enroll", "--end-probation", &own], None).await;
    assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
    assert_eq!(on_probation().await.len(), 1, "nobody confirmed it yet");
    let proposal: ProposalId =
        serde_json::from_value(asked["reply"]["proposal_id"].clone()).unwrap();
    let (_, text, confirmation) = confirmed(&host, &key, me.device, proposal).await;
    assert!(text.contains(&own), "{text}");
    let confirm = ConfirmRequest {
        secret_grants: Vec::new(),
        confirmation: Some(confirmation),
        proposal,
    };
    let confirm = serde_json::to_string(&confirm).unwrap();
    let (_, reply) = host.cli(&["confirm", "--args", &confirm], None).await;
    assert_eq!(reply["reply"]["outcome"], "durably-queued", "{reply}");
    assert_eq!(on_probation().await, []);
    until("the principal hears that its probation ended", async || {
        let status = rtk(&machine, &["daemon", "status"]).await;
        status["probation"].is_null().then_some(())
    })
    .await;
}

/// A link for a person: their first device names its keys in a ceremony on the new machine, they
/// authenticate with their passkey, and only then does the link's creator see them and compare
/// the code. Without the first ceremony nothing reaches the creator, and the link stays unused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrollment_link_gives_a_person_their_first_device() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let webauthn = format!(
        "[webauthn]\nrp_id = \"{}\"\norigin = \"{}\"\n",
        passkey::RP_ID,
        passkey::ORIGIN
    );
    let (mut daemons, _broker, remote) = strangers(&env, &[&webauthn]).await;
    let mut host = daemons.remove(0);
    let key = device_key(&mut host).await;
    let up = UpRequest {
        broker: Some(remote),
        display_name: None,
    };
    let me = completed(host.call::<ops::Up>(&up).await);
    let args = enrollment(team(&host).await, "human").to_string();
    let created = rtk(&host, &["link", "create", "--args", &args]).await;
    let link = created["link"].as_str().unwrap().to_owned();
    let (mut machine, at) = new_machine(&host, created["share_url"].as_str().unwrap()).await;

    // Their recovery code goes to the client they hold, which the ceremony names.
    let client = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::OsRng);
    let recipient = data_encoding::HEXLOWER.encode(&client.public_key().to_bytes());
    let args = json!({ "recipient": recipient }).to_string();
    let (_, asked) = machine
        .cli(&["enroll", "--link", &at, "--args", &args], None)
        .await;
    assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
    let proposal = serde_json::from_value(asked["reply"]["proposal_id"].clone()).unwrap();
    let get = json!({ "link": link }).to_string();
    let view = rtk(&host, &["link", "get", "--args", &get]).await;
    assert!(view["enrolling"].is_null(), "{view}");

    let own = device_key(&mut machine).await;
    let device = completed(
        machine
            .call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await,
    );
    let rtk_sdk::TypedDecision::FirstDeviceEnrollment(decision) =
        rtk_codec::from_slice(&device.proposal.decode().unwrap().decision).unwrap()
    else {
        panic!("a first-device enrollment");
    };
    let (view, text, confirmation) = confirmed(&machine, &own, decision.device, proposal).await;
    assert!(text.contains(&recipient), "{text}");
    let person = passkey::Passkey::new();
    let present = passkey::PRESENT | passkey::VERIFIED;
    let authentication = person.authenticate(&view, passkey::ORIGIN, present);
    let args = json!({
        "recipient": recipient,
        "confirmation": confirmation,
        "authentication": Rce::new(&authentication).unwrap(),
    })
    .to_string();
    let seen = rtk(&machine, &["enroll", "--link", &at, "--args", &args]).await;
    machine.restart().await;

    let waiting = enrolling(&host, &link).await;
    assert_eq!(waiting["code"], seen["code"], "both sides show one code");
    confirm(&host, &key, me.device, &waiting).await;
    let credential = enrolled(&mut machine, &at).await;
    assert_eq!(credential.kind, rtk_proto::PrincipalKind::Human);
    assert_eq!(json!(credential.principal_id), waiting["principal"]);
    let mine = completed(machine.call::<ops::Up>(&up).await);
    assert_eq!(mine.principal, credential.principal_id);
}

fn host_time() -> Timestamp {
    rtk_env::Clock::now(&rtk_env::SystemClock)
}
