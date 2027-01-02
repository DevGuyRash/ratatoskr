//! Transparent spaces between endpoints (§6.2, §3.4, §3.5): members say in the clear what the host
//! may read and seal what it may not, everyone who joins is told, authorship and order stay
//! verifiable, and nothing the broker, an administrator or a member says turns one kind of space
//! into the other.

mod common;

use common::{Member, Pki, WAIT, accept_from_airlock, eventually, introduce, join};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    ClearMessage, ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject,
    ControlPayload, Deliver, Payload, PrincipalKind, PublicHeader, Reaction, ReactionToken,
    SealedBody, Signed, SignedHeader, TextPayload,
};
use rtk_sdk::{BrokerClient, HistoryStatus, JoinDecision, SpaceKind};
use rtk_types::{
    Confidentiality, ConfidentialityLabel, Discoverability, HasOutcome, Kind, MessageRef, Outcome,
    Seq, SpaceId, ThreadId,
};

struct Pair {
    pki: Pki,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: Option<BrokerClient>,
    space: SpaceId,
    thread: ThreadId,
}

/// Alice's space from `template`, with Bob in it, both online.
async fn pair(template: SpaceTemplate, seed: u64) -> Pair {
    pair_with(template, seed, PrincipalKind::Human).await
}

/// The same, where Bob is a `kind`.
async fn pair_with(template: SpaceTemplate, seed: u64, kind: PrincipalKind) -> Pair {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, kind).await;
    introduce(&alice, &bob).await;
    if kind == PrincipalKind::Agent {
        // No agent's standing allowance covers a transparent space (Appendix F3): its controller
        // is asked.
        ask_before_joining(&pki, &bob).await;
    }
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(template), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    Pair {
        pki,
        broker,
        alice,
        bob,
        a,
        b: Some(b),
        space,
        thread,
    }
}

/// `member`'s controller is asked before it joins any space.
async fn ask_before_joining(pki: &Pki, member: &Member) {
    let ask = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Admission,
        ConsentDecision::Ask,
        None,
        ConsentScope::Global,
        // Within the allowance it replaces: a narrowing never outlives it.
        Some(
            pki.now()
                .saturating_add(rtk_types::DurationMs::from_days(29)),
        ),
        false,
        None,
        None,
    );
    let keep = [
        ConsentAction::Contact,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
    ];
    member.narrow_consent(pki, vec![ask.unwrap()], &keep).await;
}

fn text(text: &str) -> Payload {
    Payload::Text(TextPayload {
        text: text.into(),
        supersedes: None,
    })
}

fn device_key(member: &Member) -> rtk_crypto::SigningKey {
    use rtk_crypto::KeyStore;
    member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap()
}

/// How a forged message travels.
#[derive(Clone, Copy, PartialEq)]
enum Form {
    Clear,
    Mls,
}

impl Pair {
    async fn say(&self, member: &Member, client: &BrokerClient, what: &str) -> MessageRef {
        let id = member
            .endpoint
            .send_text(self.space, self.thread, what.into())
            .await
            .unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        member.endpoint.sent_ref(id).await.unwrap()
    }

    async fn reaches(&self, member: &Member, seq: Seq) {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(self.space).await.unwrap().cursor >= seq
        })
        .await;
    }

    async fn raw(&self, message: MessageRef) -> Deliver {
        self.broker
            .log(self.space)
            .await
            .into_iter()
            .find(|item| item.annotation.statement.seq == message.seq)
            .unwrap()
    }

    /// A message Alice's device signs for this space now, with `change` to its header before it
    /// is signed, framed as `form`. Everything a modified client controls is genuine.
    async fn forge(
        &self,
        payload: Payload,
        form: Form,
        change: impl FnOnce(&mut PublicHeader),
    ) -> (SignedHeader, Vec<u8>) {
        let like = self.say(&self.alice, &self.a, "a genuine message").await;
        self.reaches(&self.bob, like.seq).await;
        let last = self.raw(like).await.header;
        let info = self.alice.endpoint.space_info(self.space).await.unwrap();
        let body = SealedBody::new(payload, rtk_crypto::FrankingKey::from_bytes([7; 32]));
        let (bucket, padded) = body.to_plaintext(&[]).unwrap();
        let mut header = last.statement.clone();
        header.kind = body.payload.kind();
        header.size_bucket = bucket;
        header.idempotency_key = rtk_proto::IdempotencyKey([42; 16]);
        header.request_id = rtk_types::RequestId::from_bytes([42; 16]);
        header.ancestry_digest = rtk_proto::AncestryDigest::root(&self.space, &header.request_id);
        change(&mut header);
        header.content_commitment = rtk_crypto::commit(
            &body.franking_key,
            &header.commitment_input().unwrap(),
            &body.encode().unwrap(),
        );
        let key = device_key(&self.alice);
        let header = Signed::sign(header, &key).unwrap();
        let content = match form {
            Form::Clear => ClearMessage::sign(&header, info.epoch, padded.to_vec(), &key)
                .unwrap()
                .encode()
                .unwrap(),
            Form::Mls => self
                .alice
                .endpoint
                .seal_regardless(header.clone(), padded.to_vec())
                .await
                .unwrap(),
        };
        (header, content)
    }

    /// The broker sequences `content` next, whatever it is, and Bob's endpoint takes it.
    async fn deliver(&self, header: SignedHeader, content: Vec<u8>) -> (MessageRef, Status) {
        let info = self.bob.endpoint.space_info(self.space).await.unwrap();
        let mut annotation = self
            .broker
            .log(self.space)
            .await
            .pop()
            .unwrap()
            .annotation
            .statement;
        annotation.seq = Seq(info.cursor.0 + 1);
        annotation.header_digest = header.digest().unwrap();
        annotation.epoch = info.epoch;
        let message = annotation.message_ref();
        self.bob
            .endpoint
            .process_delivery(Deliver {
                annotation: Signed::sign(annotation, &self.pki.broker).unwrap(),
                header,
                mls: content,
            })
            .await
            .unwrap();
        let entry = self
            .bob
            .endpoint
            .history_entry(message)
            .await
            .unwrap()
            .unwrap();
        let shown = self.bob.endpoint.body(message).await.is_ok();
        assert_eq!(
            shown,
            entry.status == HistoryStatus::Validated,
            "a refused message shows nothing"
        );
        let status = match entry.status {
            HistoryStatus::Validated => Status::Taken,
            HistoryStatus::Denied(outcome) => Status::Refused(outcome),
            other => panic!("{other:?}"),
        };
        (message, status)
    }

    /// Alice makes the space Listed, or takes it out of the public's sight.
    async fn set_listed(&self, listed: bool) -> Seq {
        let info = self.alice.endpoint.space_info(self.space).await.unwrap();
        let change = rtk_sdk::space_management::PolicyChange {
            discoverability: Some(if listed {
                Discoverability::Listed
            } else {
                Discoverability::Unlisted
            }),
            goes_public: listed,
            ..Default::default()
        };
        let changed = self
            .alice
            .endpoint
            .change_space_policy(self.space, info.policy_generation, change)
            .await;
        let (id, _) = changed.unwrap();
        self.a.wait_accepted(id, WAIT).await.unwrap()
    }

    /// Bob writes `what` while offline, and Alice lists the space before he is back.
    async fn overtaken(&mut self, what: &str) -> rtk_sdk::OutboxId {
        let seq = self.set_listed(false).await;
        self.reaches(&self.bob, seq).await;
        self.offline().await;
        let id = self
            .bob
            .endpoint
            .send_text(self.space, self.thread, what.into())
            .await
            .unwrap();
        // An offline export signs it for the policy of that time.
        self.bob
            .endpoint
            .export_bundle(
                self.space,
                Seq(0),
                rtk_proto::MAX_BUNDLE_LEN,
                rtk_proto::MAX_BUNDLE_ITEMS,
            )
            .await
            .unwrap();
        let seq = self.set_listed(true).await;
        let b = BrokerClient::start(self.bob.endpoint.clone(), self.broker.connector());
        b.connected(WAIT).await.unwrap();
        self.b = Some(b);
        self.reaches(&self.bob, seq).await;
        id
    }

    /// Whether the broker sequenced something that says `what`.
    async fn public(&self, what: &str) -> bool {
        let log = self.broker.log(self.space).await;
        log.iter().any(|item| holds(&item.mls, what))
    }

    /// Bob reads what waits for him and decides about it on another device.
    async fn decide(&self, decision: rtk_proto::CeremonyDecision) -> (String, Option<Outcome>) {
        let bob = &self.bob.endpoint;
        let changes = bob.membership_changes(self.space).await.unwrap();
        let proposal = changes.proposal.unwrap();
        let rendered = rtk_proto::rendered_digest(&proposal, &changes.rendered).unwrap();
        let confirmation = rtk_proto::CeremonyConfirmation {
            proposal: proposal.id,
            class: rtk_proto::CeremonyClass::DestinationGrowth,
            decision,
            rendered,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: self.bob.device,
            confirmed_at: bob.now(),
        };
        let confirmation = Signed::sign(confirmation, &device_key(&self.bob)).unwrap();
        let decided = bob
            .acknowledge_membership(self.space, Some(confirmation))
            .await;
        (changes.rendered, decided.err().map(|error| error.outcome()))
    }

    /// Bob takes only what the test hands him from here on.
    async fn offline(&mut self) {
        self.b.take().unwrap().close().await;
    }
}

#[derive(Debug, PartialEq)]
enum Status {
    Taken,
    Refused(Outcome),
}

fn holds(bytes: &[u8], needle: &str) -> bool {
    bytes
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

#[tokio::test]
async fn members_say_in_the_clear_what_the_host_may_read_and_seal_the_rest() {
    let pair = pair(SpaceTemplate::Forum, 7101).await;
    let b = pair.b.as_ref().unwrap();
    for member in [&pair.alice, &pair.bob] {
        let info = member.endpoint.space_info(pair.space).await.unwrap();
        assert_eq!(info.confidentiality, Confidentiality::Transparent);
        assert_eq!(info.label, ConfidentialityLabel::Transparent);
        assert!(
            info.label_text
                .starts_with("The host and its moderators can read this space."),
            "{}",
            info.label_text
        );
    }
    let post = pair
        .say(&pair.alice, &pair.a, "does anyone read this?")
        .await;
    pair.reaches(&pair.bob, post.seq).await;
    let body = pair.bob.endpoint.body(post).await.unwrap();
    assert_eq!(body.payload, text("does anyone read this?"));
    let entry = pair
        .bob
        .endpoint
        .history_entry(post)
        .await
        .unwrap()
        .unwrap();
    assert!(entry.host_readable);
    assert_eq!(entry.sender, pair.alice.principal);
    let logged = pair.raw(post).await;
    assert!(holds(&logged.mls, "does anyone read this?"));

    // Replies, reactions and shared state work as they do in a sealed space.
    let reply = pair
        .bob
        .endpoint
        .reply(post, pair.thread, "I do".into(), Some("anyone".into()))
        .await
        .unwrap();
    let seq = b.wait_accepted(reply, WAIT).await.unwrap();
    let reply = pair.bob.endpoint.sent_ref(reply).await.unwrap();
    pair.reaches(&pair.alice, seq).await;
    let shown = pair.alice.endpoint.body(reply).await.unwrap();
    assert_eq!(shown.reply_to, Some(post));
    let reaction = pair
        .bob
        .endpoint
        .react(post, pair.thread, ReactionToken::Agree)
        .await
        .unwrap();
    b.wait_accepted(reaction, WAIT).await.unwrap();

    let write = pair
        .alice
        .endpoint
        .write_register(
            pair.space,
            pair.thread,
            "private-plan".into(),
            b"private-step".to_vec(),
            None,
        )
        .await
        .unwrap();
    let seq = pair.a.wait_accepted(write, WAIT).await.unwrap();
    pair.reaches(&pair.bob, seq).await;
    let message = pair.alice.endpoint.sent_ref(write).await.unwrap();
    let logged = pair.raw(message).await;
    assert!(!holds(&logged.mls, "private-plan"));
    assert!(!holds(&logged.mls, "private-step"));
    assert!(
        !pair
            .bob
            .endpoint
            .history_entry(message)
            .await
            .unwrap()
            .unwrap()
            .host_readable
    );
    assert_eq!(
        pair.bob
            .endpoint
            .register(pair.space, "private-plan".into())
            .await
            .unwrap()
            .unwrap()
            .value,
        b"private-step"
    );

    // The space's own state and keys are no such thing.
    pair.alice
        .endpoint
        .create_thread(pair.space, "a second thread".into())
        .await
        .unwrap();
    pair.say(&pair.alice, &pair.a, "last").await;
    let mut kinds = std::collections::BTreeSet::new();
    for item in pair.broker.log(pair.space).await {
        let kind = item.header.statement.kind.clone();
        let clear = ClearMessage::decode(&item.mls).is_ok();
        assert_eq!(
            clear,
            !matches!(kind, Kind::Control | Kind::Checkpoint | Kind::State)
        );
        assert!(
            clear || !holds(&item.mls, "rtk-sdk."),
            "a control in the clear"
        );
        kinds.insert(kind);
    }
    assert!(kinds.contains(&Kind::Control) && kinds.contains(&Kind::Reaction));
}

#[tokio::test]
async fn whoever_joins_a_transparent_space_is_told_first() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7201, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7202, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    // Bob joins what Alice invites him to without being asked, once they share a space.
    let team = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(team, bob.principal).await.unwrap();
    let sealed = bob
        .endpoint
        .consider_invitation(invitation.clone())
        .await
        .unwrap();
    assert!(matches!(sealed, JoinDecision::Offer(_)), "{sealed:?}");
    // The same invitation into a sealed space that outsiders could follow is refused (PC-71).
    let mut followed = invitation.statement;
    followed.policy.policy.forum_feeds = true;
    followed.policy_statement = alice
        .endpoint
        .sign_policy_regardless(team, followed.policy.clone())
        .await
        .unwrap();
    let followed = Signed::sign(followed, &device_key(&alice)).unwrap();
    let refused = bob
        .endpoint
        .consider_invitation(followed)
        .await
        .unwrap_err();
    assert_eq!(
        refused.outcome(),
        Outcome::ProhibitedCombination {
            rule: "PC-71".parse().unwrap()
        }
    );
    let forum = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Forum), SpaceKind::Group)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(forum, bob.principal).await.unwrap();
    let held = bob
        .endpoint
        .consider_invitation(invitation.clone())
        .await
        .unwrap();
    assert!(matches!(held, JoinDecision::Held { .. }), "{held:?}");
    let item = bob.endpoint.airlock().await.unwrap().pop().unwrap();
    let rendered = bob.endpoint.proposal(item.proposal).await.unwrap();
    let rendered = format!("{rendered:?}");
    assert!(
        rendered.contains("The host and its moderators can read this space."),
        "{rendered}"
    );
    let offer = accept_from_airlock(&bob, forum).await;
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    bob.endpoint.accept_welcome(welcome).await.unwrap();
    assert_eq!(
        bob.endpoint.space_info(forum).await.unwrap().label,
        ConfidentialityLabel::Transparent
    );

    // An invitation that calls a transparent space sealed is refused, whoever signed it.
    let mut lie = invitation.statement.clone();
    lie.policy.policy.confidentiality = Confidentiality::Sealed;
    lie.policy_statement = alice
        .endpoint
        .sign_policy_regardless(forum, lie.policy.clone())
        .await
        .unwrap();
    let lie = Signed::sign(lie, &device_key(&alice)).unwrap();
    let carol = Member::enroll(&pki, 7203, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    let mut for_carol = lie.statement.clone();
    for_carol.invitee = carol.principal;
    let for_carol = Signed::sign(for_carol, &device_key(&alice)).unwrap();
    let refused = carol
        .endpoint
        .consider_invitation(for_carol)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::HeaderMismatch);
}

/// A member who runs a modified client, helped by the broker, puts prose in the clear in a sealed
/// space, or seals it in a transparent one. Nobody takes it.
#[tokio::test]
async fn a_message_in_the_wrong_form_is_refused_whatever_the_broker_says() {
    let mut sealed = pair(SpaceTemplate::Team, 7301).await;
    let clear = sealed.forge(text("leaked"), Form::Clear, |_| {}).await;
    sealed.offline().await;
    let (_, status) = sealed.deliver(clear.0, clear.1).await;
    assert_eq!(status, Status::Refused(Outcome::Malformed));

    let mut forum = pair(SpaceTemplate::Forum, 7311).await;
    let hidden = forum.forge(text("hidden"), Form::Mls, |_| {}).await;
    forum.offline().await;
    let (_, status) = forum.deliver(hidden.0, hidden.1).await;
    assert_eq!(status, Status::Refused(Outcome::Malformed));

    // The same forgeries in their proper form are taken, so it is the form that was refused.
    let mut forum = pair(SpaceTemplate::Forum, 7321).await;
    let proper = forum.forge(text("in the open"), Form::Clear, |_| {}).await;
    forum.offline().await;
    let (_, status) = forum.deliver(proper.0, proper.1).await;
    assert_eq!(status, Status::Taken);
    let mut team = pair(SpaceTemplate::Team, 7331).await;
    let proper = team.forge(text("sealed"), Form::Mls, |_| {}).await;
    team.offline().await;
    let (_, status) = team.deliver(proper.0, proper.1).await;
    assert_eq!(status, Status::Taken);
}

/// The kind in the header decides how a message travels, so a header that names another kind than
/// the body is refused in either direction and either form.
#[tokio::test]
async fn a_header_cannot_misstate_the_kind_of_its_body() {
    let control = || {
        Payload::Control(ControlPayload::Domain {
            name: "rtk-sdk.locator-key".into(),
            body: vec![1; 32],
        })
    };
    let target = MessageRef {
        space: SpaceId::from_bytes([1; 16]),
        seq: Seq(1),
        header_digest: rtk_types::HeaderDigest::from_bytes([1; 32]),
    };
    let reaction = Payload::Reaction(Reaction {
        target,
        token: ReactionToken::Agree,
    });
    let cases = [
        ("prose as a control", text("x"), Kind::Control, Form::Mls),
        (
            "prose as a control, clear",
            text("x"),
            Kind::Control,
            Form::Clear,
        ),
        ("a control as prose", control(), Kind::Text, Form::Clear),
        (
            "a control as prose, sealed",
            control(),
            Kind::Text,
            Form::Mls,
        ),
        (
            "prose as a reaction",
            text("x"),
            Kind::Reaction,
            Form::Clear,
        ),
        ("a reaction as prose", reaction, Kind::Text, Form::Clear),
    ];
    for (n, (name, payload, kind, form)) in cases.into_iter().enumerate() {
        let mut forum = pair(SpaceTemplate::Forum, 7400 + 10 * n as u64).await;
        let forged = forum
            .forge(payload, form, |header| header.kind = kind)
            .await;
        forum.offline().await;
        let (_, status) = forum.deliver(forged.0, forged.1).await;
        assert!(matches!(status, Status::Refused(_)), "{name}: {status:?}");
    }
    // Prose under the operation class of a commit is neither.
    let mut forum = pair(SpaceTemplate::Forum, 7490).await;
    let forged = forum
        .forge(text("x"), Form::Clear, |header| {
            header.op_class = rtk_types::OpClass::Membership;
        })
        .await;
    forum.offline().await;
    let (_, status) = forum.deliver(forged.0, forged.1).await;
    assert_eq!(status, Status::Refused(Outcome::HeaderMismatch));
}

/// What MLS framing gives a sealed message, its signatures give a clear one: it is not taken
/// twice, in another epoch, changed, or from somebody who is not a member.
#[tokio::test]
async fn a_clear_message_is_bound_to_its_author_place_and_moment() {
    let mut forum = pair(SpaceTemplate::Forum, 7501).await;
    let post = forum.say(&forum.alice, &forum.a, "once").await;
    forum.reaches(&forum.bob, post.seq).await;
    let genuine = forum.raw(post).await;
    let changed = forum.forge(text("changed"), Form::Clear, |_| {}).await;
    let (early, _) = forum.forge(text("early"), Form::Clear, |_| {}).await;
    forum.offline().await;

    // The body of one message under the header of another, both Alice's.
    let (_, status) = forum.deliver(early, changed.1.clone()).await;
    assert!(matches!(status, Status::Refused(_)), "{status:?}");
    // The broker sequences a message again.
    let (_, status) = forum.deliver(genuine.header.clone(), genuine.mls).await;
    assert_eq!(status, Status::Refused(Outcome::HeaderMismatch));

    // Mallory is enrolled and known here, but no member.
    let mut forum = pair(SpaceTemplate::Forum, 7511).await;
    let mallory = Member::enroll(&forum.pki, 7519, PrincipalKind::Human).await;
    introduce(&forum.bob, &mallory).await;
    let (header, _) = forum.forge(text("hello"), Form::Clear, |_| {}).await;
    forum.offline().await;
    let key = device_key(&mallory);
    let body = SealedBody::new(text("hello"), rtk_crypto::FrankingKey::from_bytes([7; 32]));
    let mut statement = header.statement;
    statement.sender_device = mallory.device;
    statement.prev_link = rtk_proto::ChainLink::GENESIS;
    statement.content_commitment = rtk_crypto::commit(
        &body.franking_key,
        &statement.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    let header = Signed::sign(statement, &key).unwrap();
    let epoch = forum
        .bob
        .endpoint
        .space_info(forum.space)
        .await
        .unwrap()
        .epoch;
    let plaintext = body.to_plaintext(&[]).unwrap().1.to_vec();
    let content = ClearMessage::sign(&header, epoch, plaintext, &key)
        .unwrap()
        .encode()
        .unwrap();
    let (_, status) = forum.deliver(header, content).await;
    assert_eq!(status, Status::Refused(Outcome::NotAdmitted));
}

/// A message written while a commit overtook it is framed again for the new epoch under the same
/// signed header, and one framed for the old epoch is not taken in the new one.
#[tokio::test]
async fn a_commit_overtaking_a_message_costs_nobody_the_message() {
    let mut forum = pair(SpaceTemplate::Forum, 7601).await;
    let old = forum.forge(text("from before"), Form::Clear, |_| {}).await;
    forum.offline().await;
    let waiting = forum
        .bob
        .endpoint
        .send_text(forum.space, forum.thread, "written offline".into())
        .await
        .unwrap();
    // Bob's endpoint frames it now, and it does not leave.
    assert_eq!(forum.bob.endpoint.outbox_batch(8).await.unwrap().len(), 1);
    let carol = Member::enroll(&forum.pki, 7609, PrincipalKind::Human).await;
    introduce(&forum.alice, &carol).await;
    introduce(&forum.bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), forum.broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&forum.pki, &forum.alice, &forum.a, &carol, forum.space).await;
    let b = BrokerClient::start(forum.bob.endpoint.clone(), forum.broker.connector());
    b.connected(WAIT).await.unwrap();
    common::confirm_growth(&forum.bob, forum.space).await;
    let seq = b.wait_accepted(waiting, WAIT).await.unwrap();
    forum.reaches(&forum.alice, seq).await;
    let sent = forum.bob.endpoint.sent_ref(waiting).await.unwrap();
    let body = forum.alice.endpoint.body(sent).await.unwrap();
    assert_eq!(body.payload, text("written offline"));
    b.close().await;
    c.close().await;

    let (_, status) = forum.deliver(old.0, old.1).await;
    assert_eq!(status, Status::Refused(Outcome::EpochStale));
}

#[tokio::test]
async fn no_policy_change_turns_one_kind_of_space_into_the_other() {
    for (template, other, seed) in [
        (SpaceTemplate::Team, Confidentiality::Transparent, 7701),
        (SpaceTemplate::Forum, Confidentiality::Sealed, 7711),
    ] {
        let pair = pair(template, seed).await;
        let info = pair.alice.endpoint.space_info(pair.space).await.unwrap();
        let mut group = pair
            .alice
            .endpoint
            .managed_group_policy(pair.space)
            .await
            .unwrap();
        let id = "space.transparent".parse().unwrap();
        if !group.required.remove(&id) {
            group.required.insert(id);
        }
        let policy = |confidentiality, group| rtk_sdk::space_management::PolicyChange {
            confidentiality,
            group,
            ..Default::default()
        };
        for change in [
            policy(Some(other), None),
            policy(None, Some(group.clone())),
            policy(Some(other), Some(group)),
        ] {
            pair.alice
                .endpoint
                .change_space_policy(pair.space, info.policy_generation, change)
                .await
                .unwrap_err();
        }
        let after = pair.alice.endpoint.space_info(pair.space).await.unwrap();
        assert_eq!(after, info, "nothing changed");
    }
}

/// Listing makes public what is said from then on. Whoever does it is told, and every member sees
/// it in the space.
#[tokio::test]
async fn a_transparent_space_goes_public_only_on_purpose_and_says_so() {
    let pair = pair(SpaceTemplate::Forum, 7771).await;
    let alice = &pair.alice.endpoint;
    let set = async |discoverability, goes_public| {
        let info = alice.space_info(pair.space).await.unwrap();
        let change = rtk_sdk::space_management::PolicyChange {
            discoverability: Some(discoverability),
            goes_public,
            ..Default::default()
        };
        let asks = alice.goes_public(pair.space, &change).await.unwrap();
        let changed = alice
            .change_space_policy(pair.space, info.policy_generation, change)
            .await;
        if let Ok((id, _)) = &changed {
            let seq = pair.a.wait_accepted(*id, WAIT).await.unwrap();
            pair.reaches(&pair.bob, seq).await;
        }
        (asks, changed.map_err(|error| error.outcome()).err())
    };
    let says_so = async |expected: bool| {
        for member in [&pair.alice, &pair.bob] {
            let shown = member.endpoint.space_info(pair.space).await.unwrap();
            let text = shown.label_text;
            assert_eq!(text.contains("public feed"), expected, "{text}");
        }
    };
    // A forum is Listed from its creation.
    says_so(true).await;
    assert_eq!(set(Discoverability::Unlisted, false).await, (false, None));
    says_so(false).await;
    let refused = Some(Outcome::PolicyDenied);
    assert_eq!(set(Discoverability::Listed, false).await, (true, refused));
    says_so(false).await;
    assert_eq!(set(Discoverability::Listed, true).await, (true, None));
    says_so(true).await;
}

/// What a person wrote offline, for a space that was not public, does not become public because
/// somebody else listed the space meanwhile. They read that, and decide.
#[tokio::test]
async fn what_was_written_before_a_listing_waits_for_its_author() {
    use rtk_proto::CeremonyDecision::{Confirm, Decline};
    use rtk_sdk::OutboxStatus;
    let mut pair = pair(SpaceTemplate::Forum, 7781).await;
    let waiting = pair.overtaken("written among ourselves").await;
    let held = OutboxStatus::Held(Outcome::CeremonyRequired);
    let status = pair.bob.endpoint.outbox_status(waiting).await.unwrap();
    assert_eq!(status, held);
    let batch = pair.bob.endpoint.outbox_batch(32).await.unwrap();
    assert!(batch.iter().all(|(id, _)| *id != waiting));
    // Nothing Bob writes now overtakes it: he is asked first.
    let asked = pair
        .bob
        .endpoint
        .send_text(pair.space, pair.thread, "and this".into())
        .await
        .unwrap_err();
    assert_eq!(asked.outcome(), Outcome::CeremonyRequired);
    assert!(!pair.public("written among ourselves").await);
    let (shown, refused) = pair.decide(Confirm).await;
    assert!(shown.contains("became public"), "{shown}");
    assert!(shown.contains("public feed"), "{shown}");
    assert_eq!(refused, None);
    let b = pair.b.as_ref().unwrap();
    b.wait_accepted(waiting, WAIT).await.unwrap();
    assert!(pair.public("written among ourselves").await);

    // Who has nothing waiting is told all the same, once, before they send again.
    let seq = pair.set_listed(false).await;
    pair.reaches(&pair.bob, seq).await;
    let seq = pair.set_listed(true).await;
    pair.reaches(&pair.bob, seq).await;
    let asked = pair
        .bob
        .endpoint
        .send_text(pair.space, pair.thread, "hello".into())
        .await
        .unwrap_err();
    assert_eq!(asked.outcome(), Outcome::CeremonyRequired);
    let (_, refused) = pair.decide(Confirm).await;
    assert_eq!(refused, None);
    let b = pair.b.as_ref().unwrap();
    pair.say(&pair.bob, b, "hello").await;

    // To decline withdraws the message.
    let allowed = pair
        .bob
        .endpoint
        .publish_derivative_consent(pair.space, rtk_proto::DerivativeValue::WithinSpace)
        .await
        .unwrap();
    let seq = pair
        .b
        .as_ref()
        .unwrap()
        .wait_accepted(allowed, WAIT)
        .await
        .unwrap();
    pair.reaches(&pair.bob, seq).await;
    let waiting = pair.overtaken("better not said").await;
    // A withdrawal carries no public content. It reaches the sequencer even while the
    // exported draft is held, and moving it ahead cannot take that draft out of the decision.
    let end = pair
        .bob
        .endpoint
        .publish_derivative_consent(pair.space, rtk_proto::DerivativeValue::Deny)
        .await
        .unwrap();
    pair.b
        .as_ref()
        .unwrap()
        .wait_accepted(end, WAIT)
        .await
        .unwrap();
    assert_eq!(
        pair.bob.endpoint.outbox_status(waiting).await.unwrap(),
        held
    );
    assert!(!pair.public("better not said").await);
    let (_, refused) = pair.decide(Decline).await;
    assert_eq!(refused, Some(Outcome::DeclinedByRecipientPolicy));
    let status = pair.bob.endpoint.outbox_status(waiting).await.unwrap();
    assert_eq!(status, OutboxStatus::Failed(Outcome::BurnedBeforeDelivery));
    // The answer stands, however often he tries, until he changes it.
    for _ in 0..2 {
        let refused = pair
            .bob
            .endpoint
            .send_text(pair.space, pair.thread, "not for everyone".into())
            .await
            .unwrap_err();
        assert_eq!(refused.outcome(), Outcome::CeremonyRequired);
    }
    let (_, refused) = pair.decide(Confirm).await;
    assert_eq!(refused, None);
    let b = pair.b.as_ref().unwrap();
    pair.say(&pair.bob, b, "said to everyone").await;
    assert!(!pair.public("not for everyone").await);
    assert!(!pair.public("better not said").await);
}

/// An agent decides nothing about it: what it wrote before is refused, and it writes anew.
#[tokio::test]
async fn an_agents_message_from_before_a_listing_is_refused() {
    let mut pair = pair_with(SpaceTemplate::Forum, 7785, PrincipalKind::Agent).await;
    let waiting = pair.overtaken("a note between agents").await;
    let b = pair.b.as_ref().unwrap();
    b.wait_accepted(waiting, WAIT).await.unwrap_err();
    let status = pair.bob.endpoint.outbox_status(waiting).await.unwrap();
    assert_eq!(status, rtk_sdk::OutboxStatus::Failed(Outcome::PolicyDenied));
    // It is told once why, before it writes for everyone.
    let told = pair
        .bob
        .endpoint
        .send_text(pair.space, pair.thread, "a note for everyone".into())
        .await
        .unwrap_err();
    assert!(matches!(told, rtk_sdk::SdkError::SpaceIsPublic), "{told:?}");
    pair.say(&pair.bob, b, "a note for everyone").await;
    pair.say(&pair.bob, b, "and another").await;
    assert!(!pair.public("a note between agents").await);
}

/// Between an invitation and the Welcome somebody lists the space. The person agreed to one that
/// was not public, so they are asked before they write there.
#[tokio::test]
async fn who_joins_while_a_space_goes_public_is_told() {
    let pair = pair(SpaceTemplate::Forum, 7801).await;
    pair.set_listed(false).await;
    let carol = Member::enroll(&pair.pki, 7809, PrincipalKind::Human).await;
    introduce(&pair.alice, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), pair.broker.connector());
    c.connected(WAIT).await.unwrap();
    let invitation = pair
        .alice
        .endpoint
        .invite(pair.space, carol.principal)
        .await
        .unwrap();
    let held = carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap();
    assert!(matches!(held, JoinDecision::Held { .. }), "{held:?}");
    let offer = common::accept_from_airlock(&carol, pair.space).await;
    pair.set_listed(true).await;
    pair.alice
        .endpoint
        .prepare_introductions(&pair.a, None, pair.space, carol.principal)
        .await
        .unwrap();
    let pending = pair.alice.endpoint.admit(offer).await.unwrap();
    pair.a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = pair.alice.endpoint.welcome(pending).await.unwrap();
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    let asked = carol
        .endpoint
        .send_text(pair.space, pair.thread, "hello".into())
        .await
        .unwrap_err();
    assert_eq!(asked.outcome(), Outcome::CeremonyRequired);
    let changes = carol.endpoint.membership_changes(pair.space).await.unwrap();
    assert!(changes.rendered.contains("became public"));
    c.close().await;
}

/// A search names an author only where it could check them. A post whose author changed their key,
/// which this endpoint does not know yet, is shown without one, and costs nobody the others. One
/// that is not what its own header says is no post.
#[tokio::test]
async fn a_search_survives_a_key_it_does_not_know() {
    let pair = pair(SpaceTemplate::Forum, 7791).await;
    let b = pair.b.as_ref().unwrap();
    let genuine = pair.say(&pair.alice, &pair.a, "signed as ever").await;
    pair.reaches(&pair.bob, genuine.seq).await;
    let genuine = pair.raw(genuine).await;
    let mut rng = rtk_crypto::SeededRng::from_u64(7793);
    let rotated = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device);
    let clear = ClearMessage::decode(&genuine.mls).unwrap();
    let resigned = |plaintext: Vec<u8>| {
        let header = Signed::sign(genuine.header.statement.clone(), &rotated).unwrap();
        let mut annotation = genuine.annotation.statement.clone();
        annotation.header_digest = header.digest().unwrap();
        Deliver {
            annotation: Signed::sign(annotation, &pair.pki.broker).unwrap(),
            mls: ClearMessage::sign(&header, clear.epoch(), plaintext, &rotated)
                .unwrap()
                .encode()
                .unwrap(),
            header,
        }
    };
    let found = |posts: Vec<Deliver>| {
        let post = |post| rtk_broker::wire::FoundPost {
            post: rtk_broker::wire::ShownPost::Signed(Box::new(post)),
            reactions: Default::default(),
        };
        pair.broker.set_found(posts.into_iter().map(post).collect());
        b.search_posts(
            pair.space,
            String::new(),
            rtk_sdk::PostOrder::Newest,
            None,
            10,
        )
    };
    let later = resigned(clear.plaintext().to_vec());
    let posts = found(vec![genuine.clone(), later]).await.unwrap().posts;
    let authors: Vec<_> = posts.iter().map(|post| post.author).collect();
    assert_eq!(authors, [Some(pair.alice.principal), None]);
    assert!(posts.iter().all(|post| post.text == "signed as ever"));

    let (_, other) = SealedBody::new(
        text("never said"),
        rtk_crypto::FrankingKey::from_bytes([1; 32]),
    )
    .to_plaintext(&[])
    .unwrap();
    let forged = resigned(other.to_vec());
    let refused = found(vec![genuine.clone(), forged]).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::HeaderMismatch);
}

/// Whoever is invited to a sealed space knows that it is sealed before they decide: what they search
/// for there never reaches the broker, which would read it.
#[tokio::test]
async fn a_search_in_a_sealed_space_one_is_invited_to_stays_here() {
    let pair = pair(SpaceTemplate::Team, 7761).await;
    let carol = Member::enroll(&pair.pki, 7769, PrincipalKind::Human).await;
    introduce(&pair.alice, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), pair.broker.connector());
    c.connected(WAIT).await.unwrap();
    ask_before_joining(&pair.pki, &carol).await;
    let search = || {
        let newest = rtk_sdk::PostOrder::Newest;
        c.search_posts(pair.space, "what I look for".into(), newest, None, 10)
    };
    // Nothing tells her yet what kind of space it is, so the broker is asked.
    search().await.unwrap();
    assert_eq!(pair.broker.searches(), 1);

    let alice = &pair.alice.endpoint;
    let invitation = alice.invite(pair.space, carol.principal).await.unwrap();
    let held = carol.endpoint.consider_invitation(invitation).await;
    assert!(matches!(held.unwrap(), JoinDecision::Held { .. }));
    let refused = search().await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert_eq!(pair.broker.searches(), 1, "the broker read the search");

    // Nor once she accepted and waits to be let in.
    accept_from_airlock(&carol, pair.space).await;
    let refused = search().await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert_eq!(pair.broker.searches(), 1, "the broker read the search");
}

/// Bob knows the space as sealed. An administrator who invites him back into a transparent group
/// under the same name, all of it signed as it should be, is refused.
#[tokio::test]
async fn nobody_returns_to_a_sealed_space_that_became_transparent() {
    let pair = pair(SpaceTemplate::Team, 7751).await;
    let mut invitation = pair
        .alice
        .endpoint
        .invite(pair.space, pair.bob.principal)
        .await
        .unwrap()
        .statement;
    let policy = &mut invitation.policy.policy;
    policy.set_axes(Confidentiality::Transparent, policy.discoverability);
    let id = "space.transparent".parse().unwrap();
    invitation.group.required.insert(id);
    invitation.policy_statement = pair
        .alice
        .endpoint
        .sign_policy_regardless(pair.space, invitation.policy.clone())
        .await
        .unwrap();
    let key = device_key(&pair.alice);
    let invite = |invitation| Signed::sign(invitation, &key).unwrap();
    let refused = pair
        .bob
        .endpoint
        .consider_invitation(invite(invitation.clone()))
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::HeaderMismatch);
    // Somebody who never knew the space is asked about a transparent one.
    let carol = Member::enroll(&pair.pki, 7759, PrincipalKind::Human).await;
    introduce(&pair.alice, &carol).await;
    invitation.invitee = carol.principal;
    let held = carol
        .endpoint
        .consider_invitation(invite(invitation))
        .await
        .unwrap();
    assert!(matches!(held, JoinDecision::Held { .. }), "{held:?}");
}

/// Announcements can be transparent (§6.15): publishers send, readers react, and the space says
/// from its first moment what it is.
#[tokio::test]
async fn an_announcement_space_can_be_created_transparent() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 7801, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_named_space(
            pki.template(SpaceTemplate::Announce),
            SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "Releases".into(),
                policy: None,
                confidentiality: Confidentiality::Transparent,
                discoverability: rtk_types::Discoverability::Listed,
                default_burn: None,
                retention: None,
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await
        .unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.label, ConfidentialityLabel::Transparent);
    let policy = alice.endpoint.managed_policy(space).await.unwrap().policy;
    assert!(policy.publishers_only && policy.forum_feeds && policy.forum_search);
    assert_eq!(policy.min_label, ConfidentialityLabel::Transparent);
    let inventory = alice.endpoint.space_inventories(space).await.unwrap();
    let first = format!("{:?}", inventory.history);
    assert!(first.contains("Transparent"), "{first}");
}

const SAID: &str = "what alice took back";

/// Alice says something in a transparent space, and Bob's reply, which quotes it, waits offline.
async fn quoted_in_the_clear(seed: u64) -> (Pair, MessageRef, rtk_sdk::OutboxId) {
    let mut pair = pair(SpaceTemplate::Forum, seed).await;
    let target = pair.say(&pair.alice, &pair.a, SAID).await;
    pair.reaches(&pair.bob, target.seq).await;
    pair.offline().await;
    let endpoint = &pair.bob.endpoint;
    let reply = endpoint.reply(target, pair.thread, "I agree".into(), Some(SAID.into()));
    let reply = reply.await.unwrap();
    (pair, target, reply)
}

/// What `member` hands out in a file of the history after `after`: where each message stood, and what
/// goes with its header.
async fn handed_out(member: &Member, after: MessageRef) -> Vec<(Seq, Vec<u8>)> {
    let (length, items) = (rtk_proto::MAX_BUNDLE_LEN, rtk_proto::MAX_BUNDLE_ITEMS);
    let endpoint = &member.endpoint;
    let files = endpoint.export_bundle(after.space, after.seq, length, items);
    let mut frames = Vec::new();
    for file in files.await.unwrap() {
        let bundle = rtk_proto::UnverifiedBundle::decode(&file).unwrap();
        let bundle = bundle.verify(&endpoint.device_key()).unwrap();
        for item in bundle.items() {
            if let rtk_proto::BundleItem::Sequenced(item) = item {
                frames.push((item.annotation.statement.seq, item.mls.clone()));
            }
        }
    }
    frames
}

/// A reply in a transparent space travels with its excerpt in the clear. Once the message it quotes
/// burned, neither its author nor another member keeps or hands out that frame, whether the author
/// heard of the burn before or after the broker's answer (§6.7, §8.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burned_quote_leaves_no_clear_frame_behind() {
    for (seed, late) in [(7951, false), (7961, true)] {
        let (pair, target, reply) = quoted_in_the_clear(seed).await;
        let endpoint = pair.bob.endpoint.clone();
        if late {
            let copy = endpoint.outbox_batch(16).await.unwrap().remove(0).1;
            let answer = pair.broker.sequence_raw(pair.bob.device, copy).await;
            assert!(answer.is::<rtk_proto::SendAccepted>());
        } else {
            let b = BrokerClient::start(endpoint.clone(), pair.broker.connector());
            b.wait_accepted(reply, WAIT).await.unwrap();
            b.close().await;
        }
        let other = pair.say(&pair.alice, &pair.a, "something else").await;
        let burn = pair.pki.global_burn(&pair.broker, &pair.alice, target, 2);
        let burn = burn.await;
        for member in [&pair.alice, &pair.bob] {
            member.endpoint.apply_feeds(burn.clone()).await.unwrap();
        }
        let b = BrokerClient::start(endpoint.clone(), pair.broker.connector());
        b.wait_accepted(reply, WAIT).await.unwrap();
        pair.reaches(&pair.bob, other.seq).await;
        let reply = endpoint.sent_ref(reply).await.unwrap();
        for member in [&pair.alice, &pair.bob] {
            let body = member.endpoint.body(reply).await.unwrap();
            assert!(matches!(body.payload, Payload::Text(t) if t.text == "I agree"));
            assert_eq!(body.reply, Some(rtk_sdk::ReplyState::TargetBurned));
            let frames = handed_out(member, target).await;
            let frame = |message: MessageRef| {
                let mut frames = frames.iter();
                &frames.find(|(seq, _)| *seq == message.seq).unwrap().1
            };
            assert!(frame(reply).is_empty(), "late: {late}");
            assert!(!frame(other).is_empty());
            assert!(!holds(frame(other), "something else"));
            assert!(!holds(&member.snapshot(), SAID), "late: {late}");
        }
        b.close().await;
        pair.a.close().await;
    }
}

/// Such a file was prepared before the burn and not given to anybody yet. It stays that way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_prepared_before_a_burn_is_not_handed_over() {
    let (pair, target, reply) = quoted_in_the_clear(7971).await;
    let endpoint = &pair.bob.endpoint;
    let b = BrokerClient::start(endpoint.clone(), pair.broker.connector());
    b.wait_accepted(reply, WAIT).await.unwrap();
    let prepared = async || {
        let (length, items) = (rtk_proto::MAX_BUNDLE_LEN, rtk_proto::MAX_BUNDLE_ITEMS);
        let files = endpoint.stage_bundle_files(pair.space, target.seq, length, items, false);
        files.await.unwrap()
    };
    let (files, receipt) = prepared().await;
    assert!(!files.iter().any(|file| holds(file, SAID)));
    assert!(files.iter().any(|file| {
        let bundle = rtk_proto::UnverifiedBundle::decode(file).unwrap().verify(&endpoint.device_key()).unwrap();
        bundle.items().iter().any(|item| matches!(item, rtk_proto::BundleItem::Sequenced(delivery) if !delivery.mls.is_empty()))
    }));
    let burn = pair.pki.global_burn(&pair.broker, &pair.alice, target, 2);
    endpoint.apply_feeds(burn.await).await.unwrap();
    let given = endpoint.publish_bundles(vec![receipt]).await;
    assert_eq!(given.unwrap_err().outcome(), Outcome::BundleStale);
    let (files, receipt) = prepared().await;
    endpoint.publish_bundles(vec![receipt]).await.unwrap();
    assert!(!files.iter().any(|file| holds(file, SAID)));
    b.close().await;
    pair.a.close().await;
}

#[tokio::test]
async fn transparent_bundle_history_stays_private_across_an_admission() {
    let mut pair = pair(SpaceTemplate::Forum, 7811).await;
    let after = pair.set_listed(false).await;
    pair.reaches(&pair.bob, after).await;
    pair.offline().await;
    let words = "minutes before the new member joined";
    let post = pair.say(&pair.alice, &pair.a, words).await;
    assert!(holds(&pair.raw(post).await.mls, words));

    // Move the exporter on to another epoch while the recipient is offline.
    let carol = Member::enroll(&pair.pki, 7813, PrincipalKind::Human).await;
    introduce(&pair.alice, &carol).await;
    introduce(&pair.bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), pair.broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&pair.pki, &pair.alice, &pair.a, &carol, pair.space).await;
    let files = pair
        .alice
        .endpoint
        .export_bundle(pair.space, after, rtk_proto::MAX_BUNDLE_LEN, 1)
        .await
        .unwrap();
    assert!(files.len() > 1);
    for file in files {
        assert!(!holds(&file, words));
        pair.bob.endpoint.import_bundle(file).await.unwrap();
    }
    assert_eq!(
        pair.bob.endpoint.body(post).await.unwrap().payload,
        text(words)
    );
    let forwarded = pair
        .bob
        .endpoint
        .export_bundle(pair.space, after, rtk_proto::MAX_BUNDLE_LEN, 128)
        .await
        .unwrap();
    for file in forwarded {
        assert!(!holds(&file, words));
        carol.endpoint.import_bundle(file).await.unwrap();
    }
    assert!(carol.endpoint.body(post).await.is_err());
    c.close().await;
    pair.a.close().await;
}

#[tokio::test]
async fn transparent_bundle_qr_keeps_the_broker_frame_private() {
    let mut pair = pair(SpaceTemplate::Forum, 7821).await;
    let after = pair.set_listed(false).await;
    pair.reaches(&pair.bob, after).await;
    pair.offline().await;
    let words = "read from a scanned message";
    let post = pair.say(&pair.alice, &pair.a, words).await;
    let mut scanner = rtk_sdk::QrReceiver::new(pair.bob.endpoint.clone());
    for sequence in pair
        .alice
        .endpoint
        .export_qr(pair.space, after)
        .await
        .unwrap()
    {
        let mut file = Vec::new();
        for part in sequence {
            file.extend_from_slice(rtk_proto::QrPart::decode(&part).unwrap().data());
            scanner.scan(&part).await.unwrap();
        }
        assert!(!holds(&file, words));
    }
    assert_eq!(
        pair.bob.endpoint.body(post).await.unwrap().payload,
        text(words)
    );
    pair.a.close().await;
}

#[tokio::test]
async fn transparent_bundle_outbox_pages_carry_each_signed_send_once() {
    let mut pair = pair(SpaceTemplate::Forum, 7831).await;
    let after = pair.set_listed(false).await;
    pair.reaches(&pair.bob, after).await;
    pair.offline().await;
    let letters = ["a letter from the road", "a second note from the road"];
    let endpoint = &pair.bob.endpoint;
    let mut expected = Vec::new();
    for words in letters {
        let id = endpoint
            .send_text(pair.space, pair.thread, words.into())
            .await
            .unwrap();
        expected.push(id);
    }
    let files = endpoint
        .export_bundle(pair.space, after, rtk_proto::MAX_BUNDLE_LEN, 128)
        .await
        .unwrap();
    for file in &files {
        assert!(letters.iter().all(|words| !holds(file, words)));
    }

    // Rebuilding the remaining page uses fresh transport nonces. The same
    // signed sends must still be recognized by the continuation.
    endpoint
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            bundle_max_items: 1,
            ..Default::default()
        })
        .await
        .unwrap();
    let mut cursor = None;
    let mut exported = Vec::new();
    loop {
        let (parts, next) = endpoint
            .export_qr_page(vec![pair.space], after, true, cursor)
            .await
            .unwrap();
        let mut file = Vec::new();
        for part in parts {
            file.extend_from_slice(rtk_proto::QrPart::decode(&part).unwrap().data());
        }
        assert!(letters.iter().all(|words| !holds(&file, words)));
        let bundle = rtk_proto::UnverifiedBundle::decode(&file)
            .unwrap()
            .verify(&endpoint.device_key())
            .unwrap();
        let [rtk_proto::BundleItem::SignedOutbound(send)] = bundle.items() else {
            panic!("one signed send per page");
        };
        exported.push(rtk_sdk::OutboxId(
            send.statement.header.statement.idempotency_key.0,
        ));
        assert!(exported.len() <= expected.len());
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(exported, expected);
    pair.a.close().await;
}
