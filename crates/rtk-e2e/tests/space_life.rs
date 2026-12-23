//! A person closes a space, pads it and burns a copy with the shipped `rtk` against the shipped
//! daemon and broker, across a crash of the daemon (PRD §5, §8.2–§8.4).
#![cfg(unix)]
mod support;
use rtk_api::{
    Operation,
    dto::{Reply, Response, *},
    ops,
};
use rtk_types::{BurnTrigger, Outcome, RequestId, SpaceId, WakeLevel};
use support::{Daemon, WAIT, completed};

/// Run `rtk <words> --args <request>` and read its reply.
async fn rtk<O: Operation>(
    daemon: &Daemon,
    words: &[&str],
    request: &O::Request,
) -> Response<O::Result>
where
    O::Request: serde::Serialize,
    O::Result: serde::de::DeserializeOwned,
{
    let request = serde_json::to_string(request).unwrap();
    let mut args = words.to_vec();
    args.extend(["--args", &request]);
    let (_, reply) = daemon.cli(&args, None).await;
    serde_json::from_value(reply).unwrap()
}

fn outcome<T>(response: Response<T>) -> Option<Outcome> {
    match response.reply {
        Reply::Completed { .. } => None,
        Reply::Reported { outcome, .. } => Some(outcome),
    }
}

fn text(space: SpaceId, key: u8, text: &str, burn: Option<BurnChoice>) -> MessageSendRequest {
    MessageSendRequest {
        automatic: None,
        role_mentions: Vec::new(),
        space,
        thread: None,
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
        burn,
        derivative_policy: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_closes_a_space_and_it_stays_closed_after_a_crash() {
    let mut daemon = Daemon::start().await;
    let (status, _) = daemon.cli(&["up"], None).await;
    assert!(status.success());
    let created = completed(
        rtk::<ops::SpaceCreate>(
            &daemon,
            &["space", "create"],
            &SpaceCreateRequest {
                name: "a project".into(),
                template: "template.team".parse().unwrap(),
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                required_capabilities: Vec::new(),
                retention: None,
                policy: None,
                profile: CryptoProfile::Standard,
                history_policy: HistoryPolicy::ReShare,
                archive_custodians: Vec::new(),
                witnesses: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await,
    );
    let space = created.space;
    assert_eq!(created.size_buckets, rtk_proto::DEFAULT_SIZE_BUCKETS);
    completed(
        rtk::<ops::SpacePolicySetPadding>(
            &daemon,
            &["space", "policy-set-padding"],
            &PaddingRequest {
                space,
                if_generation: created.policy_generation,
                size_buckets: Some(vec![4096, 65_536]),
            },
        )
        .await,
    );
    let send = async |daemon: &Daemon, key: u8, words: &str, burn: Option<BurnChoice>| {
        completed(rtk::<ops::MessageSend>(daemon, &["send"], &text(space, key, words, burn)).await)
            .message
    };
    let kept = send(&daemon, 1, "the minutes", None).await;
    let own = send(&daemon, 2, "a draft", None).await;
    let brief = send(
        &daemon,
        3,
        "until we are done",
        Some(BurnChoice {
            triggers: vec![BurnTrigger::OnSpaceClose],
            hide_until_floor: false,
        }),
    )
    .await;
    completed(
        rtk::<ops::BurnOwnCopy>(
            &daemon,
            &["burn-own-copy"],
            &MessageRequest { message: own },
        )
        .await,
    );
    let request = SpaceRequest { space };
    let closed = completed(rtk::<ops::SpaceClose>(&daemon, &["space", "close"], &request).await);

    daemon
        .process
        .as_ref()
        .unwrap()
        .signal(nix::sys::signal::Signal::SIGKILL);
    daemon.process.as_mut().unwrap().wait().await;
    daemon.restart().await;
    let (status, _) = daemon.cli(&["up"], None).await;
    assert!(status.success());

    let view = completed(rtk::<ops::SpaceGet>(&daemon, &["space", "get"], &request).await);
    assert!(view.closed.is_some());
    assert_eq!(view.size_buckets, [4096, 65_536]);
    assert_eq!(
        completed(rtk::<ops::SpaceClose>(&daemon, &["space", "close"], &request).await),
        closed
    );
    let read = async |message| {
        rtk::<ops::MessageRead>(&daemon, &["message", "read"], &MessageRequest { message }).await
    };
    assert_eq!(
        completed(read(kept).await).text.as_deref(),
        Some("the minutes")
    );
    for gone in [own, brief] {
        tokio::time::timeout(WAIT, async {
            while outcome(read(gone).await).is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("burned");
    }
    assert_eq!(
        outcome(
            rtk::<ops::MessageSend>(&daemon, &["send"], &text(space, 4, "one more thing", None))
                .await
        ),
        Some(Outcome::PolicyDenied)
    );
}
