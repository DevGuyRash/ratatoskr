//! Transparent spaces (PRD §6.2, §6.9, §6.15, §13.1, §17.5) through the shipped `rtkd`, `rtk` and
//! `rtk-broker`: a person creates a forum and a transparent announcement space, posts, reacts,
//! searches at the broker, moderates, and anyone reads the feed with a plain `GET`. Every surface
//! says that the host can read the space, a sealed space never becomes one, and the broker's
//! store holds a sealed space's words nowhere.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::{Backend, Env, Https};
use provisioned::{confirmed, device_key, moderated_team, provisioned};
use rtk_api::{dto::*, ops};
use rtk_types::{
    BurnTrigger, Confidentiality, ConfidentialityLabel, Discoverability, DurationMs, MessageRef,
    Outcome, RequestId, SpaceId,
};
use serde_json::{Value, json};
use support::{Daemon, WAIT, completed};

const NOTICE: &str = "The host and its moderators can read this space.";

async fn until(mut check: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !check().await {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("condition reached");
}

fn creation(
    name: &str,
    template: &str,
    confidentiality: Confidentiality,
    discoverability: Discoverability,
) -> SpaceCreateRequest {
    SpaceCreateRequest {
        external_rejoin: false,
        name: name.into(),
        template: template.parse().unwrap(),
        confidentiality,
        discoverability,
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
    }
}

/// One `rtk` command with JSON arguments; its result.
async fn rtk(daemon: &Daemon, command: &[&str], arguments: &impl serde::Serialize) -> Value {
    let arguments = serde_json::to_string(arguments).unwrap();
    let mut line = command.to_vec();
    line.extend(["--args", &arguments]);
    let (status, reply) = daemon.cli(&line, None).await;
    assert!(status.success(), "{command:?}: {reply}");
    reply["reply"]["result"].clone()
}

fn key() -> RequestId {
    let mut key = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut key);
    RequestId::from_bytes(key)
}

fn message(space: SpaceId, text: &str, burn: Option<BurnTrigger>) -> MessageSendRequest {
    serde_json::from_value(json!({
        "space": space, "thread": null, "text": text, "idempotency_key": key(),
        "reply_to": null, "quote": null, "retention": null,
        "burn": burn.map(|trigger| json!({"triggers": [trigger]})), "derivative_policy": null,
    }))
    .unwrap()
}

struct Forum<'a> {
    daemon: &'a Daemon,
    space: SpaceId,
    https: &'a Https,
}

impl Forum<'_> {
    async fn post(&self, text: &str) -> MessageRef {
        self.post_burning(text, None).await
    }

    async fn post_burning(&self, text: &str, burn: Option<BurnTrigger>) -> MessageRef {
        let message = message(self.space, text, burn);
        self.daemon.call::<ops::MessageSend>(&message).await;
        self.found(text).await
    }

    /// `rtk message edit`, once the edit is sequenced.
    async fn edit(&self, message: MessageRef, text: &str) -> MessageRef {
        let edit = json!({"message": message, "text": text, "idempotency_key": key()}).to_string();
        let (_, reply) = self
            .daemon
            .cli(&["message", "edit", "--args", &edit], None)
            .await;
        assert_ne!(reply["reply"]["outcome"], "policy-denied", "{reply}");
        self.found(text).await
    }

    /// The message that says `text`, in this endpoint's own history.
    async fn found(&self, text: &str) -> MessageRef {
        let search = SearchRequest {
            space: Some(self.space),
            query: text.into(),
            page: page(self.space),
        };
        let mut found = None;
        until(async || {
            let page = completed(self.daemon.call::<ops::MessageSearch>(&search).await);
            found = page.items.into_iter().next();
            found.is_some()
        })
        .await;
        let found: MessageView = found.unwrap();
        assert!(found.host_readable.is_some(), "a message says who reads it");
        found.message
    }

    /// What `rtk space search` prints.
    async fn search(&self, query: &str, order: &str) -> Vec<Value> {
        let arguments = json!({
            "space": self.space, "query": query, "order": order, "limit": 50, "cursor": null,
        });
        let result = rtk(self.daemon, &["space", "search"], &arguments).await;
        result["items"].as_array().unwrap().clone()
    }

    async fn feed(&self, format: &str) -> common::Reply {
        let space = data_encoding::HEXLOWER.encode(self.space.as_bytes());
        self.https
            .request(
                "GET",
                &format!("/v1/feeds/{space}.{format}"),
                Vec::new(),
                &[],
            )
            .await
    }

    async fn fed(&self) -> Vec<String> {
        let reply = self.feed("json").await;
        assert_eq!(reply.status, 200);
        let feed: Value = serde_json::from_slice(&reply.body).unwrap();
        feed["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["content_text"].as_str().unwrap().to_owned())
            .collect()
    }
}

fn page(space: SpaceId) -> PageRequest {
    PageRequest {
        space: Some(space),
        cursor: None,
        limit: 10,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forum_works_through_the_shipped_programs_and_says_who_reads_it() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (daemon, broker, remote) = provisioned(&env, "").await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote.clone()),
                display_name: None,
            })
            .await,
    );
    let address = remote
        .trim_start_matches("wss://")
        .trim_end_matches("/v1/ws")
        .parse()
        .unwrap();
    let https = Https::new(address, &env.ca);

    // Before anything exists, the template says what it makes.
    let template = rtk(
        &daemon,
        &["template", "get"],
        &json!({"template": "template.forum"}),
    )
    .await;
    assert_eq!(template["confidentiality"], "transparent");
    assert!(
        template["description"]
            .as_str()
            .unwrap()
            .contains("moderators can read it")
    );

    let create = creation(
        "Open Forum",
        "template.forum",
        Confidentiality::Transparent,
        Discoverability::Listed,
    );
    let created = rtk(&daemon, &["space", "create"], &create).await;
    let view: SpaceView = serde_json::from_value(created).unwrap();
    assert_eq!(view.label, ConfidentialityLabel::Transparent);
    assert!(view.label_text.starts_with(NOTICE), "{}", view.label_text);
    let forum = Forum {
        daemon: &daemon,
        space: view.space,
        https: &https,
    };
    let listed = completed(
        daemon
            .call::<ops::SpaceList>(&PageRequest {
                space: None,
                cursor: None,
                limit: 50,
            })
            .await,
    );
    let shown = listed.items.iter().find(|s| s.space == view.space).unwrap();
    assert_eq!(shown.label, ConfidentialityLabel::Transparent);
    // The label history starts with the space.
    let inventory = completed(
        daemon
            .call::<ops::SpaceInventory>(&SpaceRequest { space: view.space })
            .await,
    );
    let history = inventory.history.decode().unwrap();
    assert_eq!(
        history.current().unwrap().decision.label,
        ConfidentialityLabel::Transparent
    );

    let welcome = forum.post("Welcome to the parser forum").await;
    let read = rtk(&daemon, &["message", "read"], &json!({"message": welcome})).await;
    assert_eq!(read["host_readable"], true, "a post says who reads it");
    let question = forum.post("Why is the parser slow on Mondays").await;
    // Listing follows creation once the space's admission key is out.
    until(async || forum.feed("json").await.status == 200).await;
    assert_eq!(
        forum.fed().await,
        [
            "Why is the parser slow on Mondays",
            "Welcome to the parser forum"
        ]
    );
    let atom = String::from_utf8(forum.feed("atom").await.body).unwrap();
    assert!(atom.contains("<title>Open Forum</title>"), "{atom}");
    assert_eq!(atom.matches("<entry>").count(), 2);

    let react = ReactionRequest {
        space: view.space,
        reaction: rtk_proto::Reaction {
            target: welcome,
            token: rtk_proto::ReactionToken::Thanks,
        },
    };
    daemon.call::<ops::ReactionSend>(&react).await;
    until(async || forum.search("welcome", "newest").await[0]["reactions"]["thanks"] == 1).await;
    assert!(
        forum.search("", "reactions").await.is_empty(),
        "nobody lifts their own post"
    );
    let found = forum.search("PARSER mondays", "newest").await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["message"], json!(question));
    assert_eq!(
        found[0]["author"],
        json!(up.principal),
        "authorship is checked against what the author signed"
    );

    // Its administrator moderates: the post is gone here, in search and in the feed.
    rtk(
        &daemon,
        &["burn"],
        &BurnRequest {
            message: question,
            preserve_for_report: None,
        },
    )
    .await;
    assert!(forum.search("mondays", "newest").await.is_empty());
    assert_eq!(forum.fed().await, ["Welcome to the parser forum"]);
    // Nobody but the operator's moderators hides a post from the public only.
    let hide = serde_json::to_string(&MessageModerateRequest {
        message: welcome,
        hidden: true,
    })
    .unwrap();
    let (status, refused) = daemon
        .cli(&["message", "moderate", "--args", &hide], None)
        .await;
    assert!(!status.success());
    assert_eq!(refused["reply"]["outcome"], "not-found");

    // An announcement space can be transparent too, and says so from the start.
    let releases = creation(
        "Releases",
        "template.announce",
        Confidentiality::Transparent,
        Discoverability::Listed,
    );
    let releases = rtk(&daemon, &["space", "create"], &releases).await;
    let releases: SpaceView = serde_json::from_value(releases).unwrap();
    assert_eq!(releases.label, ConfidentialityLabel::Transparent);
    assert!(releases.label_text.starts_with(NOTICE));
    let releases = Forum {
        space: releases.space,
        ..forum
    };
    releases.post("Version two is out").await;
    until(async || releases.feed("json").await.status == 200).await;
    assert_eq!(releases.fed().await, ["Version two is out"]);
    drop(broker);
    drop(daemon);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_space_never_becomes_transparent_or_asks_its_host_to_search_it() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (daemon, broker, remote) = provisioned(&env, "").await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote),
                display_name: None,
            })
            .await,
    );
    let club = creation(
        "Club",
        "template.community",
        Confidentiality::Sealed,
        Discoverability::Private,
    );
    let club: SpaceView =
        serde_json::from_value(rtk(&daemon, &["space", "create"], &club).await).unwrap();
    assert_eq!(club.confidentiality, Confidentiality::Sealed);
    let secret = "squirrel gathering at noon";
    daemon
        .call::<ops::MessageSend>(&message(club.space, secret, None))
        .await;
    let search = SearchRequest {
        space: Some(club.space),
        query: "squirrel".into(),
        page: page(club.space),
    };
    until(async || {
        let page = completed(daemon.call::<ops::MessageSearch>(&search).await);
        page.items
            .first()
            .is_some_and(|message| message.host_readable == Some(false))
    })
    .await;

    // The query itself would tell the host something: it is refused here.
    let at_broker = SpaceSearchRequest {
        space: club.space,
        query: "squirrel".into(),
        order: PostOrderView::Newest,
        limit: 10,
        cursor: None,
    };
    let refused = daemon.call::<ops::SpaceSearch>(&at_broker).await;
    assert!(
        matches!(
            refused.reply,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                ..
            }
        ),
        "{refused:?}"
    );
    let update = json!({
        "space": club.space,
        "if_generation": club.policy_generation,
        "confidentiality": "transparent",
    });
    let (status, refused) = daemon
        .cli(&["space", "update", "--args", &update.to_string()], None)
        .await;
    assert!(!status.success(), "{refused}");
    assert_eq!(refused["reply"]["outcome"], "policy-denied");
    let after = completed(
        daemon
            .call::<ops::SpaceGet>(&SpaceRequest { space: club.space })
            .await,
    );
    assert_eq!(after.confidentiality, Confidentiality::Sealed);
    assert_ne!(after.label, ConfidentialityLabel::Transparent);

    drop(broker);
    drop(daemon);
    let mut stored = 0usize;
    for entry in std::fs::read_dir(env.dir.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            stored += bytes.len();
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "{} holds the message",
                path.display()
            );
        }
    }
    assert!(stored > 0, "the broker's store was read");
}

async fn attach(daemon: &Daemon, remote: &str) -> UpResult {
    let request = UpRequest {
        broker: Some(remote.into()),
        display_name: None,
    };
    completed(daemon.call::<ops::Up>(&request).await)
}

fn https(env: &Env, remote: &str) -> Https {
    let address = remote
        .trim_start_matches("wss://")
        .trim_end_matches("/v1/ws")
        .parse()
        .unwrap();
    Https::new(address, &env.ca)
}

/// Two people, each with the shipped programs: one finds the other's forum in the directory, reads
/// it, asks to join, is told who reads it before they decide, and posts. The broker's operator has
/// a say in what it shows to the public.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_finds_a_forum_joins_it_knowingly_and_posts() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (mut daemons, broker, remote) = moderated_team(&env, &["", ""], 1).await;
    let (mut bob, alice) = (daemons.pop().unwrap(), daemons.pop().unwrap());
    let key = device_key(&mut bob).await;
    attach(&alice, &remote).await;
    let UpResult {
        principal: me,
        device,
        ..
    } = attach(&bob, &remote).await;
    let create = creation(
        "Open Forum",
        "template.forum",
        Confidentiality::Transparent,
        Discoverability::Listed,
    );
    let view = rtk(&alice, &["space", "create"], &create).await;
    let view: SpaceView = serde_json::from_value(view).unwrap();
    let https = https(&env, &remote);
    let owner = Forum {
        daemon: &alice,
        space: view.space,
        https: &https,
    };
    owner.post("Introduce yourself here").await;

    // Bob knows nothing but what the directory says.
    let search = json!({
        "direct_fetch_disclosed": true, "query": "forum",
        "page": {"space": null, "cursor": null, "limit": 10},
    });
    let mut listed = None;
    until(async || {
        let found = rtk(&bob, &["directory", "search"], &search).await;
        let found: Page<CardResult> = serde_json::from_value(found).unwrap();
        listed = found
            .items
            .first()
            .map(|item| item.card.decode().unwrap().subject);
        listed.is_some()
    })
    .await;
    let Some(rtk_proto::CardSubject::Space(space)) = listed else {
        panic!("a space is listed: {listed:?}")
    };
    assert_eq!(space, view.space);
    let visitor = Forum {
        daemon: &bob,
        space,
        https: &https,
    };
    let posts = visitor.search("introduce", "newest").await;
    assert_eq!(posts[0]["text"], "Introduce yourself here");

    let ask = json!({"space": space, "note": "hello", "introduction": null});
    let asked = rtk(&bob, &["join"], &ask).await["request"].clone();
    let waiting = json!({"space": space, "cursor": null, "limit": 10});
    until(async || {
        let requests = rtk(&alice, &["join", "list"], &waiting).await;
        requests["items"][0]["request"] == asked
    })
    .await;
    let approve = json!({"request": asked, "approve": true, "proposal": null}).to_string();
    let (_, approved) = alice
        .cli(&["join", "approve", "--args", &approve], None)
        .await;
    assert_eq!(approved["reply"]["outcome"], "durably-queued", "{approved}");
    // Bob's manifest lets their org invite them; for this space they are asked all the same.
    let mut held = Value::Null;
    let asked_in = tokio::time::timeout(WAIT, async {
        while held.is_null() {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let (_, airlock) = bob.cli(&["airlock", "list"], None).await;
            held = airlock["reply"]["result"]["held"][0].clone();
        }
    })
    .await;
    if asked_in.is_err() {
        let progress = json!({"space": space, "request": asked});
        let seen = rtk(&bob, &["request", "get"], &progress).await;
        let left = rtk(&alice, &["join", "list"], &waiting).await;
        let (_, airlock) = bob.cli(&["airlock", "list"], None).await;
        panic!("no invitation: Bob sees {seen}, {airlock}; Alice sees {left}");
    }
    assert_eq!(held["confidentiality"], "transparent");
    // He reads and accepts it on another device: a forum takes no decision from a shell of the
    // machine agents may run on (§20.1).
    let proposal = serde_json::from_value(held["proposal"].clone()).unwrap();
    let (_, decision, confirmation) = confirmed(&bob, &key, device, proposal).await;
    assert!(decision.contains(NOTICE), "{decision}");
    assert!(decision.contains("public feed"), "{decision}");
    let confirm = ConfirmRequest {
        secret_grants: Vec::new(),
        confirmation: Some(confirmation),
        proposal,
    };
    let confirm = serde_json::to_string(&confirm).unwrap();
    let (_, accepted) = bob.cli(&["confirm", "--args", &confirm], None).await;
    assert_eq!(accepted["reply"]["outcome"], "durably-queued", "{accepted}");
    let progress = json!({"space": space, "request": asked});
    until(async || {
        let seen = rtk(&bob, &["request", "get"], &progress).await;
        seen["status"]["accepted"] == true
    })
    .await;

    visitor.post("I am Bob, and I like squirrels").await;
    until(async || owner.search("squirrels", "newest").await.len() == 1).await;
    let post = owner.search("squirrels", "newest").await[0].clone();
    assert_eq!(post["author"], json!(me));
    // Alice reacts, whose device holds the post. Bob's holds none from before he joined (§6.9).
    let react = ReactionRequest {
        space,
        reaction: rtk_proto::Reaction {
            target: owner.found("squirrels").await,
            token: rtk_proto::ReactionToken::Thanks,
        },
    };
    alice.call::<ops::ReactionSend>(&react).await;
    until(async || owner.search("", "reactions").await.len() == 1).await;
    let ranked = owner.search("", "reactions").await;
    assert_eq!(ranked[0]["text"], "I am Bob, and I like squirrels");
    assert_eq!(owner.fed().await[0], "I am Bob, and I like squirrels");

    // The broker's operator named Bob as its moderator: he hides a post from the public, and
    // shows it again. Alice, who administers the forum, still reads it.
    let welcome = posts[0]["message"].clone();
    for (hidden, shown) in [(true, 1), (false, 2)] {
        let moderation = json!({"message": welcome, "hidden": hidden});
        rtk(&bob, &["message", "moderate"], &moderation).await;
        assert_eq!(owner.fed().await.len(), shown);
        let read = rtk(&alice, &["message", "read"], &json!({"message": welcome})).await;
        assert_eq!(read["text"], "Introduce yourself here");
    }
    drop((alice, bob, broker));
}

/// A person who makes a transparent space public reads what that means first. What was said
/// before stays where it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listing_a_transparent_space_asks_first_and_publishes_nothing_from_before() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (daemon, broker, remote) = provisioned(&env, "").await;
    attach(&daemon, &remote).await;
    let create = creation(
        "Notes",
        "template.forum",
        Confidentiality::Transparent,
        Discoverability::Private,
    );
    let view = rtk(&daemon, &["space", "create"], &create).await;
    let view: SpaceView = serde_json::from_value(view).unwrap();
    assert!(!view.label_text.contains("public feed"));
    let https = https(&env, &remote);
    let notes = Forum {
        daemon: &daemon,
        space: view.space,
        https: &https,
    };
    notes.post("a note among ourselves").await;
    let mut update = json!({
        "space": view.space,
        "if_generation": view.policy_generation,
        "discoverability": "listed",
    });
    let line = ["space", "update", "--args"];
    let (status, refused) = daemon
        .cli(&[line.as_slice(), &[&update.to_string()]].concat(), None)
        .await;
    assert!(!status.success());
    let reason = refused["reply"]["reason"].as_str().unwrap();
    assert!(reason.contains("makes public"), "{reason}");
    assert_eq!(notes.feed("json").await.status, 404);

    update["goes_public"] = json!(true);
    let listed = rtk(&daemon, &["space", "update"], &update).await;
    let listed: SpaceView = serde_json::from_value(listed).unwrap();
    assert!(
        listed.label_text.contains("public feed"),
        "every member sees it: {}",
        listed.label_text
    );
    until(async || notes.feed("json").await.status == 200).await;
    assert!(notes.fed().await.is_empty());
    notes.post("an announcement").await;
    assert_eq!(notes.fed().await, ["an announcement"]);
    assert_eq!(
        notes.search("note", "newest").await.len(),
        1,
        "a member still finds it"
    );
    drop((daemon, broker));
}

/// An edit changes what a message says, not when it burns: one that corrects a typo in "burn in a
/// few seconds" is gone with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_burns_when_the_message_it_replaces_would_have() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (daemon, broker, remote) = provisioned(&env, "").await;
    attach(&daemon, &remote).await;
    let https = https(&env, &remote);
    let mut places = Vec::new();
    for (template, confidentiality, discoverability) in [
        (
            "template.community",
            Confidentiality::Sealed,
            Discoverability::Private,
        ),
        (
            "template.forum",
            Confidentiality::Transparent,
            Discoverability::Listed,
        ),
    ] {
        let create = creation("Place", template, confidentiality, discoverability);
        let view = rtk(&daemon, &["space", "create"], &create).await;
        let view: SpaceView = serde_json::from_value(view).unwrap();
        places.push(Forum {
            daemon: &daemon,
            space: view.space,
            https: &https,
        });
    }
    let [sealed, public] = &places[..] else {
        unreachable!()
    };
    until(async || public.feed("json").await.status == 200).await;
    public.post("to stay").await;
    let soon = || {
        Some(BurnTrigger::AfterDuration {
            after: DurationMs::from_secs(15),
        })
    };
    for place in [sealed, public] {
        let typo = place.post_burning("the codde is 1234", soon()).await;
        let corrected = place.edit(typo, "the code is 1234").await;
        until(async || {
            let request = MessageRequest { message: corrected };
            matches!(
                daemon.call::<ops::MessageRead>(&request).await.reply,
                Reply::Reported {
                    outcome: Outcome::TargetBurned,
                    ..
                }
            )
        })
        .await;
    }
    until(async || public.fed().await == ["to stay"]).await;
    assert!(public.search("1234", "newest").await.is_empty());
    drop((daemon, broker));
}
