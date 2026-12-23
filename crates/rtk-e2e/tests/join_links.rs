//! Joining by link through the shipped `rtkd` and `rtk` (PRD §13.5, §13.8, §3.5). Two daemons of
//! one org share a broker and know nothing of each other. The creator makes a link, the other
//! side redeems the URL, both compare a code, and the newcomer is a guest: it sends in the named
//! thread and nowhere else, until the link is revoked with its guests.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::{Backend, Env};
use provisioned::provisioned_org;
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
    let (mut daemons, _broker, remote) = provisioned_org(&env, &["", ""]).await;
    let (mut guest, _) = daemons.remove(1);
    let (mut host, key) = daemons.remove(0);
    let mut people = Vec::new();
    for daemon in [&host, &guest] {
        let up = UpRequest {
            broker: Some(remote.clone()),
            display_name: None,
        };
        people.push(completed(daemon.call::<ops::Up>(&up).await));
    }
    let space = completed(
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
    .space;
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

    // The creator's human confirms exactly what is rendered, on another device.
    let proposal: ProposalId = serde_json::from_value(waiting["proposal"].clone()).unwrap();
    let view = completed(
        host.call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await,
    );
    let view = view.proposal.decode().unwrap();
    let rendered = rtk_sdk::render_proposal(&view).unwrap();
    assert!(rendered.text.contains(&code), "{}", rendered.text);
    let confirmation = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: view.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: people[0].device,
            confirmed_at: host_time(),
        },
        &key,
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
    let mut key = 3;
    until("the guest sends nothing more", async || {
        key += 1;
        let late = message(space, Some(thread), "still here?", key);
        let late = guest.call::<ops::MessageSend>(&late).await.reply;
        matches!(late, Reply::Reported { outcome, .. } if outcome != Outcome::DurablyQueued)
            .then_some(())
    })
    .await;
}

fn host_time() -> Timestamp {
    rtk_env::Clock::now(&rtk_env::SystemClock)
}
