//! Transparent spaces at the broker (§6.2, §6.9, §12.7, §13.1, §17.5): it takes in the clear exactly
//! what travels that way and checks who wrote it, searches and ranks the posts, serves them in a
//! feed, and drops what is burned or moderated. A sealed space takes nothing in the clear and is
//! never searched or fed. Every scenario runs on SQLite and on PostgreSQL.

mod common;

use std::collections::BTreeMap;

use common::*;
use rtk_broker::SpacePolicy;
use rtk_broker::wire::{
    Accepted, AuthorityAck, BurnSubmit, PolicyChange, PostModeration, PostOrder, ShownPost,
    SpaceCreate, SpaceSearch, SpaceSearchResults,
};
use rtk_proto::{
    Audience, BurnRequest, ClearMessage, JoinMode, Payload, PublicHeader, Reaction, ReactionToken,
    SealedBody, SendAccepted, SendMessage, Signed, TextPayload,
};
use rtk_types::{
    Confidentiality, Discoverability, Kind, MessageRef, Outcome, PrincipalId, SpaceId,
};

on_both! {
    a_transparent_space_takes_only_what_its_sender_signed => admission;
    a_sealed_space_takes_nothing_in_the_clear => sealed;
    feeds_exist_only_for_listed_transparent_spaces => feeds;
    listing_a_space_publishes_nothing_said_before => listing;
    search_answers_only_who_may_read => search_access;
    a_long_search_continues_where_it_stopped => paging;
    single_thread_policy_rejects_a_second_header_thread => single_thread;
    reactions_have_a_default_limit_even_when_coalesced => reaction_limit;
    edits_and_reactions_follow_their_post => standing;
    a_burn_takes_a_post_out_of_everything => burns;
    the_operators_moderator_hides_a_post_from_the_public => moderation;
    whether_a_space_is_transparent_never_changes => fixed;
    spam_that_is_gone_does_not_empty_the_feed => crowded;
    large_posts_that_are_hidden_do_not_empty_the_feed => hidden_crowd;
    the_public_learns_no_member_from_a_post => names;
}

fn text(text: &str) -> Payload {
    Payload::Text(TextPayload {
        text: text.into(),
        supersedes: None,
    })
}

fn edit(of: MessageRef, text: &str) -> Payload {
    Payload::Text(TextPayload {
        text: text.into(),
        supersedes: Some(of),
    })
}

fn reaction(target: MessageRef, token: ReactionToken) -> Payload {
    Payload::Reaction(Reaction { target, token })
}

fn reference(accepted: &SendAccepted) -> MessageRef {
    accepted.annotation.statement.message_ref()
}

/// Create a space of `owner`'s with these two axes (§6.2) and add `members`.
async fn space(
    owner: &mut Client,
    visibility: Discoverability,
    confidentiality: Confidentiality,
    members: &[&Identity],
) -> SpaceId {
    let space = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(owner.id.principal);
    policy.confidentiality = confidentiality;
    policy.visibility = visibility;
    if visibility == Discoverability::Listed {
        policy.join_mode = JoinMode::RequestToJoin;
        policy.card = Some(space_card(&owner.id, space, "Open Forum", "in the clear"));
    }
    let reply = owner
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy,
            retention: None,
        })
        .await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&reply).unwrap();
    if !members.is_empty() {
        add_members(owner, space, 0, members).await;
    }
    space
}

async fn post(client: &mut Client, space: SpaceId, payload: Payload) -> MessageRef {
    let message = clear_message(&client.id, space, 1, &Spec::text(), payload);
    reference(&open_or_refusal(&client.call(&message).await).unwrap())
}

async fn refusal(client: &mut Client, message: &SendMessage) -> Outcome {
    refused(&client.call(message).await)
}

fn query(space: SpaceId, query: &str) -> SpaceSearch {
    SpaceSearch {
        space,
        query: query.into(),
        order: PostOrder::Newest,
        before: None,
        limit: 50,
    }
}

async fn found(client: &mut Client, search: &SpaceSearch) -> SpaceSearchResults {
    open_or_refusal(&client.call(search).await).unwrap()
}

/// `message`, a clear message of `id`'s, changed by `change` and signed again with a commitment to
/// what it then says.
fn remade(
    id: &Identity,
    message: &SendMessage,
    change: impl FnOnce(&mut PublicHeader, &mut SealedBody),
) -> SendMessage {
    let clear = ClearMessage::decode(&message.mls).unwrap();
    let mut body = clear
        .open(&message.header, &id.key.verifying_key())
        .unwrap();
    let mut statement = message.header.statement.clone();
    change(&mut statement, &mut body);
    let (bucket, plaintext) = body.to_plaintext(&[]).unwrap();
    statement.size_bucket = bucket;
    statement.content_commitment = rtk_crypto::commit(
        &body.franking_key,
        &statement.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    let header = Signed::sign(statement, &id.key).unwrap();
    let mls = ClearMessage::sign(&header, clear.epoch(), plaintext.to_vec(), &id.key)
        .unwrap()
        .encode()
        .unwrap();
    SendMessage {
        file_instruction: None,
        audit: None,
        parent_proof: None,
        header,
        mls,
        device_generation: message.device_generation,
    }
}

/// The texts found, each read from content that verifies under `author`'s key.
fn texts(results: &SpaceSearchResults, authors: &[&Identity]) -> Vec<String> {
    results
        .posts
        .iter()
        .map(|found| {
            let post = match &found.post {
                ShownPost::Signed(post) => post,
                ShownPost::Told { text, .. } => return format!("told: {text}"),
            };
            let device = post.header.statement.sender_device;
            let author = authors.iter().find(|id| id.device == device).unwrap();
            let clear = ClearMessage::decode(&post.mls).unwrap();
            let body = clear
                .open(&post.header, &author.key.verifying_key())
                .unwrap();
            assert_eq!(
                post.annotation.statement.header_digest,
                post.header.digest().unwrap()
            );
            let Payload::Text(text) = body.payload else {
                panic!("a post is a text here")
            };
            text.text
        })
        .collect()
}

async fn feed(env: &Env, broker: &TestBroker, space: SpaceId, format: &str) -> Reply {
    let hex = data_encoding::HEXLOWER.encode(space.as_bytes());
    Https::new(broker.addr, &env.ca)
        .request("GET", &format!("/v1/feeds/{hex}.{format}"), Vec::new(), &[])
        .await
}

async fn feed_items(env: &Env, broker: &TestBroker, space: SpaceId) -> Vec<serde_json::Value> {
    let reply = feed(env, broker, space, "json").await;
    assert_eq!(reply.status, 200);
    let json: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    json["items"].as_array().unwrap().clone()
}

async fn admission(env: Env) {
    let broker = env.start(Start::default()).await;
    let (alice_id, bob_id) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let forum = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    let elsewhere = space(
        &mut alice,
        Discoverability::Private,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    resume(&mut bob, forum, 0).await;

    let sent = clear_message(&alice_id, forum, 1, &Spec::text(), text("in the open"));
    let accepted: SendAccepted = open_or_refusal(&alice.call(&sent).await).unwrap();
    let seq = accepted.annotation.statement.seq.0;
    let delivered = items_through(&mut bob, seq, WAIT).await;
    let Some(Item::Message(delivered)) = delivered.last() else {
        panic!("a clear message is delivered: {delivered:?}")
    };
    delivered.annotation.verify(&broker.key).unwrap();
    assert_eq!(delivered.mls, sent.mls, "members get what was sent");
    assert_eq!(delivered.header, sent.header);
    assert_eq!(accepted.annotation.statement.epoch, 1);

    // The same send again is the same message, and its content under another header is refused.
    let again: SendAccepted = open_or_refusal(&alice.call(&sent).await).unwrap();
    assert!(again.deduplicated);
    let other = clear_message(&alice_id, forum, 1, &Spec::text(), text("something else"));
    let mut swapped = other.clone();
    swapped.mls.clone_from(&sent.mls);
    assert_ne!(refusal(&mut alice, &swapped).await, Outcome::Failed);
    // Written in another epoch, or for another space.
    let stale = clear_message(&alice_id, forum, 0, &Spec::text(), text("late"));
    assert_eq!(refusal(&mut alice, &stale).await, Outcome::EpochStale);
    let mut moved = other.clone();
    moved.header = clear_message(&alice_id, elsewhere, 1, &Spec::text(), text("x")).header;
    refusal(&mut alice, &moved).await;
    // Another member cannot send what Alice wrote.
    assert_eq!(refusal(&mut bob, &other).await, Outcome::SignatureInvalid);
    // Prose never travels sealed here, and what must stay sealed never travels in the clear.
    let hidden = message(&alice_id, forum, 1, &Spec::text(), b"ciphertext");
    // The broker reads content in the form its place requires, and the other form is not that.
    assert_eq!(refusal(&mut alice, &hidden).await, Outcome::Malformed);
    let control = Spec {
        kind: Kind::Control,
        ..Spec::text()
    };
    let sealed = message(&alice_id, forum, 1, &control, b"ciphertext");
    open_or_refusal::<SendAccepted>(&alice.call(&sealed).await).unwrap();
    let exposed = clear_message(
        &alice_id,
        forum,
        1,
        &control,
        Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "rtk-sdk.locator-key".into(),
            body: vec![1; 32],
        }),
    );
    refusal(&mut alice, &exposed).await;
    // The kind in the header is the body's, whichever of the two is the harmless one.
    // Everything else about such a message is genuine: its author committed to this very body.
    let target = accepted.annotation.statement.message_ref();
    for (payload, claimed) in [
        (text("prose"), Kind::Reaction),
        (reaction(target, ReactionToken::Agree), Kind::Text),
    ] {
        let genuine = clear_message(&alice_id, forum, 1, &Spec::text(), payload);
        let disguised = remade(&alice_id, &genuine, |header, _| header.kind = claimed);
        assert_eq!(
            refusal(&mut alice, &disguised).await,
            Outcome::HeaderMismatch
        );
    }

    assert_eq!(
        texts(&found(&mut bob, &query(forum, "")).await, &[&alice_id]),
        ["in the open"],
        "nothing refused was kept"
    );
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

async fn sealed(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let club = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Sealed,
        &[&bob_id],
    )
    .await;
    send_text(&mut alice, club, 1, b"sealed words").await;
    for payload in [
        text("in the clear?"),
        Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "x".into(),
            body: vec![],
        }),
    ] {
        let clear = clear_message(&alice_id, club, 1, &Spec::text(), payload);
        refusal(&mut alice, &clear).await;
    }
    let clear = clear_message(&alice_id, club, 1, &Spec::text(), text("in the clear?"));
    assert_eq!(refusal(&mut alice, &clear).await, Outcome::Malformed);
    let unknown = refused(
        &alice
            .call(&query(SpaceId::from_bytes(random16()), "words"))
            .await,
    );
    for order in [PostOrder::Newest, PostOrder::Reactions] {
        let search = SpaceSearch {
            order,
            ..query(club, "words")
        };
        assert_eq!(
            refused(&alice.call(&search).await),
            unknown,
            "a sealed space is searched like one that does not exist, also by a member"
        );
    }
    alice.close().await;
    broker.stop().await;
}

async fn feeds(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let forum = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    post(&mut alice, forum, text("Hello <world> & friends")).await;
    post(&mut alice, forum, text("second post\nwith a body")).await;
    // Addressed to one member: not for everyone.
    let named = Spec {
        audience: Audience::Principals([bob_id.principal].into()),
        ..Spec::text()
    };
    let private = clear_message(&alice_id, forum, 1, &named, text("for Bob"));
    open_or_refusal::<SendAccepted>(&alice.call(&private).await).unwrap();
    // One that burns when it is read is never listed.
    let once = clear_message(&alice_id, forum, 1, &Spec::text(), text("once"));
    let once = remade(&alice_id, &once, |header, _| {
        header.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::ViewOnce]);
    });
    open_or_refusal::<SendAccepted>(&alice.call(&once).await).unwrap();

    let atom = feed(&env, &broker, forum, "atom").await;
    assert_eq!(atom.status, 200);
    let atom = String::from_utf8(atom.body).unwrap();
    assert!(atom.contains("<title>Open Forum</title>"));
    assert!(atom.contains("Hello &lt;world&gt; &amp; friends"));
    assert_eq!(atom.matches("<entry>").count(), 2);
    let items = feed_items(&env, &broker, forum).await;
    let shown: Vec<_> = items.iter().map(|item| &item["content_text"]).collect();
    assert_eq!(
        shown,
        ["second post\nwith a body", "Hello <world> & friends"],
        "newest first"
    );

    let unlisted = space(
        &mut alice,
        Discoverability::Unlisted,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    post(&mut alice, unlisted, text("not for the public")).await;
    let club = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Sealed,
        &[&bob_id],
    )
    .await;
    send_text(&mut alice, club, 1, b"sealed words").await;
    let unknown = feed(&env, &broker, SpaceId::from_bytes(random16()), "atom").await;
    assert_eq!(unknown.status, 404);
    for other in [club, unlisted] {
        for format in ["atom", "json"] {
            let reply = feed(&env, &broker, other, format).await;
            assert_eq!(reply.status, 404);
            assert_eq!(reply.body, unknown.body, "uniform not-found");
        }
    }
    alice.close().await;
    broker.stop().await;
}

/// What was said before a space was Listed stays with those who could read it then.
async fn listing(env: Env) {
    let broker = env.start(Start::default()).await;
    let [alice_id, bob_id, carol_id, dave_id] = std::array::from_fn(|_| env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let mut carol = Client::connect(broker.addr, &env.ca, &carol_id).await;
    // Dave never joins.
    let mut dave = Client::connect(broker.addr, &env.ca, &dave_id).await;
    let place = space(
        &mut alice,
        Discoverability::Private,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    let set = |generation, visibility| {
        let mut policy = SpacePolicy::new_private(alice_id.principal);
        policy.generation = rtk_types::Generation(generation);
        policy.confidentiality = Confidentiality::Transparent;
        policy.visibility = visibility;
        if visibility == Discoverability::Listed {
            policy.join_mode = JoinMode::RequestToJoin;
            let mut card = space_card(&alice_id, place, "Open Forum", "in the clear").statement;
            card.version = generation;
            policy.card = Some(Signed::sign(card, &alice_id.key).unwrap());
        }
        PolicyChange {
            space: place,
            policy,
        }
    };
    let private = post(&mut alice, place, text("said among ourselves")).await;
    open_or_refusal::<AuthorityAck>(&alice.call(&set(2, Discoverability::Listed)).await).unwrap();
    // Her device has seen the policy it adds her under.
    let add = commit(
        &alice_id,
        place,
        1,
        rtk_types::Generation(2),
        &[&carol_id],
        &[],
    );
    open_or_refusal::<SendAccepted>(&alice.call(&add).await).unwrap();
    let under = |generation| Spec {
        policy_generation: rtk_types::Generation(generation),
        ..Spec::text()
    };
    let say = |generation, text: &str| {
        clear_message(&alice_id, place, 2, &under(generation), self::text(text))
    };
    open_or_refusal::<SendAccepted>(&alice.call(&say(2, "said to everyone")).await).unwrap();
    let all = query(place, "");
    let now_public = ["said to everyone"];
    for reader in [&mut carol, &mut dave] {
        assert_eq!(texts(&found(reader, &all).await, &[&alice_id]), now_public);
    }
    assert_eq!(
        texts(&found(&mut bob, &all).await, &[&alice_id]),
        ["said to everyone", "said among ourselves"],
        "a member keeps what it could read"
    );
    let items = feed_items(&env, &broker, place).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["content_text"], "said to everyone");
    // Nor does a reaction bring it up in the ranking.
    let liking = clear_message(
        &bob_id,
        place,
        2,
        &under(2),
        reaction(private, ReactionToken::Agree),
    );
    open_or_refusal::<SendAccepted>(&bob.call(&liking).await).unwrap();
    let ranked = SpaceSearch {
        order: PostOrder::Reactions,
        ..all.clone()
    };
    assert!(found(&mut dave, &ranked).await.posts.is_empty());

    // Listed again, it is public from there.
    let unlisted = set(3, Discoverability::Unlisted);
    open_or_refusal::<AuthorityAck>(&alice.call(&unlisted).await).unwrap();
    open_or_refusal::<SendAccepted>(&alice.call(&say(3, "among ourselves again")).await).unwrap();
    open_or_refusal::<AuthorityAck>(&alice.call(&set(4, Discoverability::Listed)).await).unwrap();
    assert!(found(&mut dave, &all).await.posts.is_empty());
    assert!(feed_items(&env, &broker, place).await.is_empty());

    // A space created as Listed is public from its first post, although its card comes later.
    let place = SpaceId::from_bytes(random16());
    let mut policy = SpacePolicy::new_private(alice_id.principal);
    policy.confidentiality = Confidentiality::Transparent;
    policy.visibility = Discoverability::Unlisted;
    policy.awaiting_card = true;
    let created = SpaceCreate {
        space: place,
        epoch: 0,
        policy: policy.clone(),
        retention: None,
    };
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&alice.call(&created).await).unwrap();
    add_members(&mut alice, place, 0, &[&bob_id]).await;
    post(&mut alice, place, text("the very first post")).await;
    refused(&dave.call(&query(place, "")).await);
    assert_eq!(feed(&env, &broker, place, "json").await.status, 404);
    policy.generation = rtk_types::Generation(2);
    policy.awaiting_card = false;
    policy.visibility = Discoverability::Listed;
    policy.join_mode = JoinMode::RequestToJoin;
    policy.card = Some(space_card(&alice_id, place, "Open Forum", "in the clear"));
    let change = PolicyChange {
        space: place,
        policy,
    };
    open_or_refusal::<AuthorityAck>(&alice.call(&change).await).unwrap();
    assert_eq!(
        texts(&found(&mut dave, &query(place, "")).await, &[&alice_id]),
        ["the very first post"]
    );
    for client in [alice, bob, carol, dave] {
        client.close().await;
    }
    broker.stop().await;
}

async fn search_access(env: Env) {
    let broker = env.start(Start::default()).await;
    let [alice_id, bob_id, carol_id, dave_id] = std::array::from_fn(|_| env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let mut carol = Client::connect(broker.addr, &env.ca, &carol_id).await;
    let mut dave = Client::connect(broker.addr, &env.ca, &dave_id).await;
    for visibility in [Discoverability::Listed, Discoverability::Private] {
        let place = space(
            &mut alice,
            visibility,
            Confidentiality::Transparent,
            &[&bob_id],
        )
        .await;
        post(&mut alice, place, text("Deploy the parser on Monday")).await;
        post(&mut alice, place, text("the parser is slow")).await;
        let named = Spec {
            audience: Audience::Principals([bob_id.principal].into()),
            ..Spec::text()
        };
        let private = clear_message(&alice_id, place, 1, &named, text("parser password hint"));
        open_or_refusal::<SendAccepted>(&alice.call(&private).await).unwrap();
        // Carol joins after all of it.
        add_members(&mut alice, place, 1, &[&carol_id]).await;

        let parser = query(place, "PARSER");
        let all = texts(&found(&mut bob, &parser).await, &[&alice_id]);
        assert_eq!(
            all,
            [
                "parser password hint",
                "the parser is slow",
                "Deploy the parser on Monday"
            ]
        );
        assert_eq!(
            texts(
                &found(&mut bob, &query(place, "monday, parser!")).await,
                &[&alice_id]
            ),
            ["Deploy the parser on Monday"],
            "every word, in any order"
        );
        let public = ["the parser is slow", "Deploy the parser on Monday"];
        if visibility == Discoverability::Listed {
            for reader in [&mut carol, &mut dave] {
                assert_eq!(texts(&found(reader, &parser).await, &[&alice_id]), public);
            }
        } else {
            assert_eq!(
                texts(&found(&mut carol, &parser).await, &[&alice_id]),
                [""; 0],
                "nothing from before it joined (§7.3)"
            );
            assert_eq!(
                refused(&dave.call(&parser).await),
                refused(
                    &dave
                        .call(&query(SpaceId::from_bytes(random16()), "parser"))
                        .await
                ),
                "to a stranger it does not exist"
            );
        }
        let long = "word ".repeat(300);
        for malformed in ["...", long.as_str()] {
            assert_eq!(
                refused(&bob.call(&query(place, malformed)).await),
                Outcome::Malformed
            );
        }
    }
    for client in [alice, bob, carol, dave] {
        client.close().await;
    }
    broker.stop().await;
}

async fn paging(env: Env) {
    let broker = env
        .start(Start {
            limits: rtk_broker::config::Limits {
                catch_up_page: 4,
                compute_threads: 2,
                ..Default::default()
            },
            ..Start::default()
        })
        .await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let forum = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    let mut expected = Vec::new();
    for n in 0..25 {
        let kind = if n % 3 == 0 { "apple" } else { "pear" };
        let line = format!("{kind} number {n}");
        post(&mut alice, forum, text(&line)).await;
        if kind == "apple" {
            expected.push(line);
        }
    }
    expected.reverse();
    let mut search = SpaceSearch {
        limit: 2,
        ..query(forum, "apple")
    };
    let mut seen = Vec::new();
    for _ in 0..expected.len() + 2 {
        let page = found(&mut alice, &search).await;
        assert!(page.posts.len() <= 2);
        seen.extend(texts(&page, &[&alice_id]));
        search.before = page.continue_before;
        if search.before.is_none() {
            break;
        }
    }
    assert_eq!(seen, expected, "every match once, newest first");
    assert_eq!(search.before, None, "and then it ends");
    alice.close().await;
    broker.stop().await;
}

async fn single_thread(env: Env) {
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &id).await;
    let space = SpaceId::from_bytes(random16());
    let mut policy = serde_json::to_value(SpacePolicy::new_private(id.principal)).unwrap();
    policy["only_thread"] = serde_json::json!(rtk_types::ThreadId::from_bytes([3; 16]));
    let created = alice
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy: serde_json::from_value(policy).unwrap(),
            retention: None,
        })
        .await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&created).unwrap();
    // A membership update has a public thread ID too.
    let mut change = commit(&id, space, 0, rtk_types::Generation(1), &[], &[]);
    let mut header = change.header.statement;
    header.thread = rtk_types::ThreadId::from_bytes([4; 16]);
    change.header = Signed::sign(header, &id.key).unwrap();
    change.mls = mls_private(space, 0, 3, &change.header.aad().unwrap(), b"commit");
    assert_eq!(refused(&alice.call(&change).await), Outcome::PolicyDenied);
    let body = b"test";
    let changed = altered_header(&id, space, &Spec::text(), body, |header| {
        header.thread = rtk_types::ThreadId::from_bytes([4; 16]);
    });
    assert_eq!(
        refusal(&mut alice, &message_with(changed, space, 0, body)).await,
        Outcome::PolicyDenied
    );
    let sent = message(&id, space, 0, &Spec::text(), body);
    open_or_refusal::<SendAccepted>(&alice.call(&sent).await).unwrap();
    alice.close().await;
    broker.stop().await;
}

async fn reaction_limit(env: Env) {
    let broker = env.start(Start::default()).await;
    let [alice_id, bob_id] = std::array::from_fn(|_| env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let forum = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    let target = post(&mut alice, forum, text("count once")).await;
    let update = || {
        clear_message(
            &bob_id,
            forum,
            1,
            &Spec::text(),
            reaction(target, ReactionToken::Thanks),
        )
    };
    let first = update();
    let accepted = reference(&open_or_refusal(&bob.call(&first).await).unwrap());
    for _ in 1..30 {
        post(&mut bob, forum, reaction(target, ReactionToken::Thanks)).await;
    }
    assert_eq!(refusal(&mut bob, &update()).await, Outcome::Overloaded);
    assert_eq!(
        reference(&open_or_refusal(&bob.call(&first).await).unwrap()),
        accepted
    );
    post(&mut bob, forum, text("ordinary message")).await;
    bob.close().await;
    alice.close().await;
    broker.stop().await;
}

async fn standing(env: Env) {
    let broker = env.start(Start::default()).await;
    let [alice_id, bob_id, carol_id] = std::array::from_fn(|_| env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let mut carol = Client::connect(broker.addr, &env.ca, &carol_id).await;
    let authors = [&alice_id, &bob_id, &carol_id];
    let forum = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&bob_id, &carol_id],
    )
    .await;
    let quiet = post(&mut alice, forum, text("a quiet post")).await;
    let liked = post(&mut alice, forum, text("a liked post")).await;
    let noted = post(&mut bob, forum, text("a noted post")).await;
    use ReactionToken::{Agree, Thanks};
    post(&mut bob, forum, reaction(liked, Agree)).await;
    post(&mut carol, forum, reaction(liked, Thanks)).await;
    // A second reaction replaces the first (§6.9: coalesced).
    post(&mut bob, forum, reaction(liked, Thanks)).await;
    post(&mut carol, forum, reaction(noted, Agree)).await;
    // What people reject is not lifted by it; the count shows it all the same.
    let spam = post(&mut bob, forum, text("buy now")).await;
    for member in [&mut alice, &mut carol] {
        post(member, forum, reaction(spam, ReactionToken::Disagree)).await;
    }
    // Nor does anybody lift their own.
    post(&mut alice, forum, reaction(quiet, Agree)).await;
    // One that names a post that is not there counts for nothing.
    let mut elsewhere = quiet;
    elsewhere.header_digest = liked.header_digest;
    post(&mut carol, forum, reaction(elsewhere, Agree)).await;
    elsewhere = quiet;
    elsewhere.space = SpaceId::from_bytes(random16());
    post(&mut carol, forum, reaction(elsewhere, Agree)).await;

    let ranked = SpaceSearch {
        order: PostOrder::Reactions,
        ..query(forum, "")
    };
    let results = found(&mut bob, &ranked).await;
    assert_eq!(texts(&results, &authors), ["a liked post", "a noted post"]);
    assert_eq!(results.posts[0].reactions, BTreeMap::from([(Thanks, 2)]));
    assert_eq!(results.posts[1].reactions, BTreeMap::from([(Agree, 1)]));

    // An edit takes the post's place with its reactions, and an edit of the edit takes that one's.
    let first = post(&mut alice, forum, edit(liked, "a liked post, edited")).await;
    post(&mut alice, forum, edit(first, "a liked post, edited twice")).await;
    // Nobody supersedes another's post.
    post(&mut bob, forum, edit(liked, "Bob was here")).await;
    let results = found(&mut bob, &ranked).await;
    assert_eq!(
        texts(&results, &authors),
        ["a liked post, edited twice", "a noted post"]
    );
    assert_eq!(results.posts[0].reactions, BTreeMap::from([(Thanks, 2)]));
    assert_eq!(
        texts(&found(&mut bob, &query(forum, "")).await, &authors),
        [
            "Bob was here",
            "a liked post, edited twice",
            "buy now",
            "a noted post",
            "a quiet post"
        ]
    );
    let items = feed_items(&env, &broker, forum).await;
    assert_eq!(items[2]["_ratatoskr"]["reactions"]["disagree"], 2);
    assert_eq!(items[1]["content_text"], "a liked post, edited twice");
    assert_eq!(items[1]["_ratatoskr"]["reactions"]["thanks"], 2);

    // Only Listed spaces are counted and ranked (§6.9).
    let private = space(
        &mut alice,
        Discoverability::Private,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    let there = post(&mut alice, private, text("inside")).await;
    post(&mut bob, private, reaction(there, Agree)).await;
    let results = found(&mut bob, &query(private, "")).await;
    assert_eq!(texts(&results, &authors), ["inside"]);
    assert!(results.posts[0].reactions.is_empty());
    let ranked = SpaceSearch {
        space: private,
        ..ranked
    };
    assert_eq!(refused(&bob.call(&ranked).await), Outcome::PolicyDenied);
    for client in [alice, bob, carol] {
        client.close().await;
    }
    broker.stop().await;
}

fn burn(by: &Identity, target: MessageRef) -> BurnSubmit {
    BurnSubmit {
        request: Signed::sign(
            BurnRequest {
                target,
                requester: by.device,
                requested_at: now(),
            },
            &by.key,
        )
        .unwrap(),
    }
}

async fn burns(env: Env) {
    let broker = env.start(Start::default()).await;
    let [alice_id, bob_id, carol_id] = std::array::from_fn(|_| env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let mut carol = Client::connect(broker.addr, &env.ca, &carol_id).await;
    let authors = [&alice_id, &bob_id, &carol_id];
    // Alice administers the forum and holds `burn`; Bob and Carol are members.
    let forum = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&bob_id, &carol_id],
    )
    .await;
    let spam = post(&mut bob, forum, text("buy now")).await;
    let kept = post(&mut bob, forum, text("a question")).await;
    let changed = post(&mut bob, forum, edit(kept, "a better question")).await;
    let liking = post(&mut carol, forum, reaction(kept, ReactionToken::Agree)).await;
    post(&mut carol, forum, reaction(spam, ReactionToken::Agree)).await;

    // A member burns its own messages (§6.10) and nobody else's.
    assert_eq!(
        refused(&carol.call(&burn(&carol_id, spam)).await),
        Outcome::PolicyDenied
    );
    let done = |frame: rtk_proto::Frame| open_or_refusal::<AuthorityAck>(&frame).map(|_| ());
    done(alice.call(&burn(&alice_id, spam)).await).unwrap();
    let ranked = SpaceSearch {
        order: PostOrder::Reactions,
        ..query(forum, "")
    };
    for search in [query(forum, ""), ranked.clone()] {
        assert_eq!(
            texts(&found(&mut bob, &search).await, &authors),
            ["a better question"],
            "a moderator's burn takes the post out of search and ranking"
        );
    }
    let items = feed_items(&env, &broker, forum).await;
    assert_eq!(items.len(), 1, "and out of the feed");

    done(carol.call(&burn(&carol_id, liking)).await).unwrap();
    assert!(found(&mut bob, &ranked).await.posts.is_empty());
    // What an edit replaced is history: it does not come back when the edit burns (§6.10).
    done(bob.call(&burn(&bob_id, changed)).await).unwrap();
    for search in [query(forum, ""), query(forum, "question"), ranked] {
        assert!(found(&mut bob, &search).await.posts.is_empty());
    }
    assert!(feed_items(&env, &broker, forum).await.is_empty());
    // To burn a replaced version takes nothing from the one shown.
    let draft = post(&mut bob, forum, text("a draft")).await;
    post(&mut bob, forum, edit(draft, "the final text")).await;
    done(bob.call(&burn(&bob_id, draft)).await).unwrap();
    assert_eq!(
        texts(&found(&mut bob, &query(forum, "")).await, &authors),
        ["the final text"]
    );
    for client in [alice, bob, carol] {
        client.close().await;
    }
    broker.stop().await;
}

async fn moderation(env: Env) {
    let [alice_id, bob_id, operator_id] = std::array::from_fn(|_| env.org.identity());
    let moderators: Vec<PrincipalId> = vec![operator_id.principal];
    let broker = env
        .start(Start {
            moderators,
            ..Start::default()
        })
        .await;
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let mut operator = Client::connect(broker.addr, &env.ca, &operator_id).await;
    let forum = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    let bad = post(&mut alice, forum, text("unlawful")).await;
    let fine = post(&mut alice, forum, text("lawful")).await;
    let hide = |post, hidden| PostModeration { post, hidden };
    // Not even the space's administrator speaks for the operator.
    assert_eq!(
        refused(&alice.call(&hide(bad, true)).await),
        refused(
            &alice
                .call(&hide(
                    MessageRef {
                        space: SpaceId::from_bytes(random16()),
                        ..bad
                    },
                    true
                ))
                .await
        )
    );
    open_or_refusal::<Accepted>(&operator.call(&hide(bad, true)).await).unwrap();
    // An edit does not bring it back.
    post(&mut alice, forum, edit(bad, "unlawful, reworded")).await;
    for reader in [&mut bob, &mut operator] {
        assert_eq!(
            texts(&found(reader, &query(forum, "")).await, &[&alice_id]),
            ["lawful"]
        );
    }
    let items = feed_items(&env, &broker, forum).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["content_text"], "lawful");
    // The members' log is theirs: what was sequenced is still delivered.
    resume(&mut bob, forum, 0).await;
    let log = items_through(&mut bob, fine.seq.0, WAIT).await;
    assert!(log.iter().any(|item| item.seq() == bad.seq.0));
    open_or_refusal::<Accepted>(&operator.call(&hide(bad, false)).await).unwrap();
    assert_eq!(
        texts(&found(&mut operator, &query(forum, "")).await, &[&alice_id]),
        ["unlawful, reworded", "lawful"]
    );
    for client in [alice, bob, operator] {
        client.close().await;
    }
    broker.stop().await;
}

async fn fixed(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    for from in [Confidentiality::Sealed, Confidentiality::Transparent] {
        let place = space(&mut alice, Discoverability::Private, from, &[]).await;
        let mut policy = SpacePolicy::new_private(alice_id.principal);
        policy.generation = rtk_types::Generation(2);
        policy.confidentiality = match from {
            Confidentiality::Sealed => Confidentiality::Transparent,
            Confidentiality::Transparent => Confidentiality::Sealed,
        };
        let change = PolicyChange {
            space: place,
            policy: policy.clone(),
        };
        assert_eq!(
            refused(&alice.call(&change).await),
            Outcome::PolicyDenied,
            "{from:?}"
        );
        // The same change without that step is an ordinary one.
        policy.confidentiality = from;
        let change = PolicyChange {
            space: place,
            policy,
        };
        open_or_refusal::<AuthorityAck>(&alice.call(&change).await).unwrap();
    }
    alice.close().await;
    broker.stop().await;
}

async fn crowded(env: Env) {
    let broker = env.start(Start::default()).await;
    let [alice_id, bob_id] = std::array::from_fn(|_| env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let forum = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    post(&mut alice, forum, text("worth reading")).await;
    let mut spam = Vec::new();
    for n in 0..101 {
        spam.push(post(&mut bob, forum, text(&format!("buy now {n}"))).await);
    }
    for message in spam {
        let burned = alice.call(&burn(&alice_id, message)).await;
        open_or_refusal::<AuthorityAck>(&burned).unwrap();
    }
    let items = feed_items(&env, &broker, forum).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["content_text"], "worth reading");
    for client in [alice, bob] {
        client.close().await;
    }
    broker.stop().await;
}

/// Hidden posts stay in the log with all their bytes. More of them than a feed may read in all, and
/// than it keeps at hand, leave the older ones where they were.
async fn hidden_crowd(env: Env) {
    let [alice_id, bob_id, operator_id] = std::array::from_fn(|_| env.org.identity());
    let broker = env
        .start(Start {
            moderators: vec![operator_id.principal],
            ..Start::default()
        })
        .await;
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let mut operator = Client::connect(broker.addr, &env.ca, &operator_id).await;
    let forum = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    post(&mut alice, forum, text("worth reading")).await;
    let padding = "buy now ".repeat(7_500);
    for n in 0..101 {
        let spam = post(&mut bob, forum, text(&format!("{n} {padding}"))).await;
        let hide = PostModeration {
            post: spam,
            hidden: true,
        };
        open_or_refusal::<Accepted>(&operator.call(&hide).await).unwrap();
    }
    let items = feed_items(&env, &broker, forum).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["content_text"], "worth reading");
    for client in [alice, bob, operator] {
        client.close().await;
    }
    broker.stop().await;
}

/// Whom a message wakes or mentions, and what it quotes, is for members. Everyone else reads its
/// words.
async fn names(env: Env) {
    let broker = env.start(Start::default()).await;
    let [alice_id, bob_id, dave_id] = std::array::from_fn(|_| env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    // Dave never joins.
    let mut dave = Client::connect(broker.addr, &env.ca, &dave_id).await;
    let forum = space(
        &mut alice,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&bob_id],
    )
    .await;
    let first = post(&mut alice, forum, text("plain")).await;
    let reply = clear_message(&alice_id, forum, 1, &Spec::text(), text("as I said"));
    let reply = remade(&alice_id, &reply, |_, body| {
        let excerpt = rtk_proto::Excerpt::Text("plain".into());
        body.reply_to = Some(first);
        body.quote = Some(rtk_proto::Quote {
            excerpt_digest: rtk_retention::derivatives::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
    });
    open_or_refusal::<SendAccepted>(&alice.call(&reply).await).unwrap();
    let waking = clear_message(&alice_id, forum, 1, &Spec::text(), text("wake up"));
    let waking = remade(&alice_id, &waking, |header, _| {
        header.wake_requested = rtk_types::WakeLevel::Normal;
        header.wake_targets = [bob_id.principal].into();
    });
    open_or_refusal::<SendAccepted>(&alice.call(&waking).await).unwrap();

    let all = query(forum, "");
    let member = found(&mut bob, &all).await;
    assert_eq!(
        texts(&member, &[&alice_id]),
        ["wake up", "as I said", "plain"]
    );
    let public = found(&mut dave, &all).await;
    assert_eq!(
        texts(&public, &[&alice_id]),
        ["told: wake up", "told: as I said", "plain"]
    );
    let bytes = rtk_codec::to_vec(&public).unwrap();
    let bob_named = bob_id.principal.to_string();
    assert!(
        !bytes
            .windows(bob_named.len())
            .any(|part| part == bob_named.as_bytes())
    );
    for client in [alice, bob, dave] {
        client.close().await;
    }
    broker.stop().await;
}

#[tokio::test]
async fn a_listed_search_can_finish_after_the_visibility_check_without_membership() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let author = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &author).await;
    let mut visitor = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let place = space(
        &mut owner,
        Discoverability::Listed,
        Confidentiality::Transparent,
        &[&env.org.identity()],
    )
    .await;
    post(&mut owner, place, text("public post")).await;
    let search = query(place, "public");
    let (seen, release) = primary.hold_page(place, rtk_types::Seq(1));
    let slow = async {
        tokio::time::timeout(WAIT, seen).await.unwrap().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let _ = release.send(());
    };
    let (reply, ()) = tokio::join!(visitor.call(&search), slow);
    let results: SpaceSearchResults = open_or_refusal(&reply).unwrap();
    assert_eq!(texts(&results, &[&author]), ["public post"]);
    owner.close().await;
    visitor.close().await;
    broker.stop().await;
}
