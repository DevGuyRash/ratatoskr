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

fn text(
    space: SpaceId,
    key: u8,
    text: &str,
    burn: Option<MessageBurnChoice>,
) -> MessageSendRequest {
    MessageSendRequest {
        automatic: None,
        role_mentions: Vec::new(),
        audience: Vec::new(),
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
    let create = [
        "space",
        "create",
        "--name",
        "a project",
        "--without-separation",
    ];
    let mut strict = create.to_vec();
    strict.extend(["--require-proven", "register"]);
    let (status, refused) = daemon.cli(&strict, None).await;
    assert!(!status.success());
    assert_eq!(
        outcome(serde_json::from_value::<Response<SpaceView>>(refused).unwrap()),
        Some(Outcome::UnsupportedRequirement {
            id: "register".parse().unwrap()
        })
    );
    let before = completed(daemon.call::<ops::ConfigGet>(&Empty {}).await);
    let refused = rtk::<ops::ConfigSet>(
        &daemon,
        &["config", "set"],
        &ConfigDocument {
            toml: r#"required_proven_broker = ["locator"]"#.into(),
        },
    )
    .await;
    assert_eq!(
        outcome(refused),
        Some(Outcome::UnsupportedRequirement {
            id: "locator".parse().unwrap()
        })
    );
    assert_eq!(
        completed(daemon.call::<ops::ConfigGet>(&Empty {}).await),
        before
    );
    let (_, created) = daemon.cli(&create, None).await;
    let created: Response<SpaceView> = serde_json::from_value(created).unwrap();
    let created = completed(created);
    let space = created.space;
    let request = serde_json::to_string(&CheckpointRequest { space }).unwrap();
    let (status, output) = daemon.cli_human(&["checkpoint", "--args", &request]).await;
    assert!(status.success(), "{output}");
    let number = output
        .lines()
        .find_map(|line| line.strip_prefix("Safety number "))
        .expect("number for comparison outside the broker");
    assert_eq!(number.split_whitespace().count(), 8);
    assert!(
        number
            .split_whitespace()
            .all(|part| part.len() == 5 && part.bytes().all(|b| b.is_ascii_digit()))
    );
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
    let send = async |daemon: &Daemon, key: u8, words: &str, burn: Option<MessageBurnChoice>| {
        // A busy machine answers that the message is saved and goes out by itself. Asking again
        // with the same key sends nothing twice and tells which message it became.
        let request = text(space, key, words, burn);
        let asked = std::time::Instant::now();
        loop {
            match rtk::<ops::MessageSend>(daemon, &["send"], &request)
                .await
                .reply
            {
                Reply::Completed {
                    result: MessageSendResult::Accepted(result),
                } => return result.message,
                Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                } if asked.elapsed() < WAIT => {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                refused => panic!("the message is sent: {refused:?}"),
            }
        }
    };
    let kept = send(&daemon, 1, "the minutes", None).await;
    let own = send(&daemon, 2, "a draft", None).await;
    let brief = send(
        &daemon,
        3,
        "until we are done",
        Some(MessageBurnChoice {
            request: None,
            triggers: vec![BurnTrigger::OnSpaceClose],
            hide_until_floor: false,
        }),
    )
    .await;
    completed(
        rtk::<ops::BurnOwnCopy>(
            &daemon,
            &["burn-own-copy"],
            &BurnRequest {
                message: own,
                preserve_for_report: None,
            },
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

/// PRD §3.9 (P17): the operator makes a security bound stricter with `rtk config set`, and from the
/// next start on what exceeds it is refused under its name. A looser one is not taken in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stricter_bound_of_the_operator_holds_after_the_restart() {
    let mut daemon = Daemon::start().await;
    let (status, up) = daemon.cli(&["up"], None).await;
    assert!(status.success());
    let principal: rtk_types::PrincipalId =
        serde_json::from_value(up["reply"]["result"]["principal"].clone()).unwrap();
    let create = [
        "space",
        "create",
        "--name",
        "a project",
        "--without-separation",
    ];
    let (_, created) = daemon.cli(&create, None).await;
    let created: Response<SpaceView> = serde_json::from_value(created).unwrap();
    let space = completed(created).space;
    let grant = async |daemon: &Daemon, minutes: u64| {
        let request = GrantRequest {
            space,
            principal,
            rights: vec![rtk_policy::Right::new("spend").unwrap()],
            expiry: rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(rtk_types::DurationMs::from_mins(minutes)),
            delegable: false,
            thread: None,
        };
        outcome(daemon.call::<ops::GrantIssue>(&request).await)
    };
    let strict = Some(Outcome::BoundViolated {
        parameter: rtk_types::Param::CapabilityTokenLifetimeSensitive,
    });
    assert_ne!(
        grant(&daemon, 30).await,
        strict,
        "the shipped bound is an hour"
    );
    let set = async |daemon: &Daemon, lifetime: &str| {
        let current = completed(daemon.call::<ops::ConfigGet>(&Empty {}).await).toml;
        let mut settings: toml::Table = current.parse().unwrap();
        let bound = (
            "capability-token-lifetime-sensitive".to_owned(),
            lifetime.into(),
        );
        settings.insert("bounds".into(), toml::Table::from_iter([bound]).into());
        let toml = settings.to_string();
        outcome(rtk::<ops::ConfigSet>(daemon, &["config", "set"], &ConfigDocument { toml }).await)
    };
    assert_eq!(set(&daemon, "2h").await, strict);
    assert_eq!(set(&daemon, "10m").await, None);
    daemon.restart().await;
    assert_eq!(grant(&daemon, 30).await, strict);
    assert_ne!(grant(&daemon, 5).await, strict);
}
