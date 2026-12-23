//! Joining by link through the shipped `rtkd` and `rtk` (PRD §13.5, §13.8, §3.5). Two daemons of
//! one org share a broker and know nothing of each other. The creator makes a link, the other
//! side redeems the URL, both compare a code, and the newcomer is a guest: it sends in the named
//! thread and nowhere else, until the link is revoked with its guests. An enrollment link makes
//! a machine without an identity a principal of the org.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::{Backend, Env};
use provisioned::{device_key, strangers};
use rtk_api::{dto::*, ops};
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

fn message(space: SpaceId, thread: Option<ThreadId>, text: &str, key: u8) -> MessageSendRequest {
    MessageSendRequest {
        space,
        thread,
        text: text.into(),
        idempotency_key: RequestId::from_bytes([key; 16]),
        reply_to: None,
        quote: None,
        mentions: Vec::new(),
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
            name: "workshop".into(),
            template: "template.team".parse().unwrap(),
            confidentiality: Confidentiality::Sealed,
            discoverability: Discoverability::Private,
            required_capabilities: vec![],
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
    guest.restart().await;
    host.restart().await;
    let waiting = until("the redeemer reaches the creator", async || {
        let view = rtk(
            &host,
            &["link", "get", "--args", &json!({"link": link}).to_string()],
        )
        .await;
        view["join"]["redeemers"].get(0).cloned()
    })
    .await;
    assert_eq!(waiting["code"], json!(code), "both sides show one code");
    assert_eq!(waiting["principal"], json!(people[1].principal));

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
            Reply::Reported {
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
            Reply::Reported {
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

/// The creator's human compares the code and confirms exactly what is rendered, on another
/// device: `waiting` is the redeemer as `rtk link get` shows it.
async fn confirm(host: &Daemon, key: &rtk_crypto::SigningKey, device: DeviceId, waiting: &Value) {
    let proposal: ProposalId = serde_json::from_value(waiting["proposal"].clone()).unwrap();
    let view = completed(
        host.call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await,
    );
    let view = view.proposal.decode().unwrap();
    let rendered = rtk_sdk::render_proposal(&view).unwrap();
    let code = waiting["code"].as_str().unwrap();
    assert!(rendered.text.contains(code), "{}", rendered.text);
    let confirmation = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: view.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device,
            confirmed_at: host_time(),
        },
        key,
    )
    .unwrap();
    let confirm = ConfirmRequest {
        secret_grants: Vec::new(),
        confirmation: Some(Rce::new(&confirmation).unwrap()),
        proposal,
    };
    let confirm = serde_json::to_string(&confirm).unwrap();
    let (_, reply) = host.cli(&["confirm", "--args", &confirm], None).await;
    assert_eq!(reply["reply"]["outcome"], "durably-queued", "{reply}");
}

/// A machine that holds nothing but the org's public trust becomes somebody by a link: it shows a
/// code, the link's creator compares it, and the machine takes on the identity the link made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrollment_link_makes_a_new_machine_a_principal_of_the_org() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (mut daemons, _broker, remote) = strangers(&env, &[""]).await;
    let mut host = daemons.remove(0);
    let key = device_key(&mut host).await;
    let up = UpRequest {
        broker: Some(remote),
        display_name: None,
    };
    let me = completed(host.call::<ops::Up>(&up).await);
    let args = json!({
        "space": me.solo.space, "level": "L1", "verb": "enroll", "mode": "once",
        "messages": [], "rights": [], "gateway": null, "approval": null, "shortener": null,
        "expiry": host_time().saturating_add(DurationMs::from_mins(30)),
        "enroll": {"principal": "agent", "approve_on_redeem": true},
    });
    // A note-to-self space is locked: no link lets anybody into anything from there (§6.11).
    let (_, locked) = host
        .cli(&["link", "create", "--args", &args.to_string()], None)
        .await;
    assert_eq!(locked["reply"]["outcome"], "policy-denied", "{locked}");
    let space = team(&host).await;
    let mut args = args;
    args["space"] = json!(space);
    let created = rtk(&host, &["link", "create", "--args", &args.to_string()]).await;
    let link = created["link"].as_str().unwrap().to_owned();
    let url = created["share_url"].as_str().unwrap().to_owned();

    let state = tempfile::tempdir().unwrap();
    std::fs::copy(
        host.state.path().join("remote-broker.rce"),
        state.path().join("remote-broker.rce"),
    )
    .unwrap();
    let mut machine = Daemon::resume(state).await;
    let file = machine.state.path().join("captures/url");
    support::private(&file, url.as_bytes());
    let at = format!("@{}", file.display());
    let seen = rtk(&machine, &["enroll", "--link", &at]).await;
    assert_eq!(seen["credential"], json!(null));
    machine.restart().await;
    let waiting = until("the new machine reaches the creator", async || {
        let view = rtk(
            &host,
            &["link", "get", "--args", &json!({"link": link}).to_string()],
        )
        .await;
        view.get("enrolling").cloned()
    })
    .await;
    assert_eq!(waiting["code"], seen["code"], "both sides show one code");
    confirm(&host, &key, me.device, &waiting).await;
    let credential: Rce<rtk_proto::Signed<rtk_proto::PrincipalCredential>> =
        until("the link answers", async || {
            let reply = rtk(&machine, &["enroll", "--link", &at]).await;
            serde_json::from_value(reply["credential"].clone()).ok()
        })
        .await;
    let credential = credential.decode().unwrap().statement;
    assert_eq!(json!(credential.principal_id), waiting["principal"]);

    // The machine starts again as that principal, in no space of its creator's.
    machine.restart().await;
    let mine = completed(machine.call::<ops::Up>(&up).await);
    assert_eq!(mine.principal, credential.principal_id);
    let members = completed(host.call::<ops::SpaceGet>(&SpaceRequest { space }).await);
    let members = serde_json::to_string(&members).unwrap();
    assert!(
        !members.contains(&credential.principal_id.to_string()),
        "{members}"
    );
}

fn host_time() -> Timestamp {
    rtk_env::Clock::now(&rtk_env::SystemClock)
}
