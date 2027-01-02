//! Who hears of the approval of a request made to some members only (PRD §6.3, §6.9, §20.1): the
//! question goes to the parties and the approvers, the answer and its proof to whoever that question
//! was put to, a revocation to whoever got the answer. A dishonest member can repeat what it guesses,
//! and a dishonest server can let a second header stand under a request's ID. Neither may add anybody.
//!
//! Alice asks and Bob, an agent, executes. Carol is the one person who approves, and a robot holds
//! `approval:sign` too. Dave is a member like any other, with a changed program.

mod common;
#[path = "common/damage.rs"]
mod damage;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::{
    DEPLOY_E2, Member, PAYOUT_E2, Pki, WAIT, eventually, introduce, loopback_network, port_of,
};
use rtk_net::Limits;
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{
    ApprovalDecision, ApprovalRequestPayload, ApprovalScope, Audience, ControlPayload,
    DerivativeValue, Payload, PrincipalKind, TextPayload,
};
use rtk_sdk::{
    ApprovalRequest, AuthorityRules, BrokerClient, Compose, EffectOutcome, EffectRunner,
    EffectTarget, ExportGrant, ExportSelection, ExternalDeclaration, HistoryStatus, HttpSystem,
    RequestSpec, SdkError, SpaceKind,
};
use rtk_testkit::{ExternalFake, ExternalMode, TestCa};
use rtk_types::{
    DurationMs, Generation, HasOutcome, MessageRef, Outcome, ProposalId, RequestId, Seq, SpaceId,
    ThreadId, WakeLevel,
};

struct World<C> {
    clock: C,
    pki: Pki,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    carol: Member,
    dave: Member,
    robot: Member,
    a: BrokerClient,
    b: BrokerClient,
    c: BrokerClient,
    d: BrokerClient,
    r: BrokerClient,
    space: SpaceId,
    thread: ThreadId,
    fake: ExternalFake,
    system: HttpSystem,
}

fn id(n: u8) -> RequestId {
    RequestId::from_bytes([n; 16])
}

fn only(members: &[&Member]) -> Audience {
    Audience::Principals(members.iter().map(|member| member.principal).collect())
}

fn rights(of: &[&str]) -> BTreeSet<Right> {
    of.iter().map(|right| Right::new(*right).unwrap()).collect()
}

async fn world(seed: u64) -> World<common::OffClock> {
    // Stay behind MLS time while letting sends retry after an epoch change.
    with_clock(seed, common::OffClock::new(-1_800_000)).await
}

async fn with_clock<C: rtk_env::Clock + Clone + 'static>(seed: u64, clock: C) -> World<C> {
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Agent).await;
    let carol = Member::enroll(&pki, seed + 2, PrincipalKind::Human).await;
    let dave = Member::enroll(&pki, seed + 3, PrincipalKind::Human).await;
    let robot = Member::enroll_org_managed(&pki, seed + 4).await;
    let all = [&alice, &bob, &carol, &dave, &robot];
    for (n, member) in all.iter().enumerate() {
        for other in &all[n + 1..] {
            introduce(member, other).await;
        }
    }
    let connect =
        |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (a, b, c, d, r) = (
        connect(&alice),
        connect(&bob),
        connect(&carol),
        connect(&dave),
        connect(&robot),
    );
    for client in [&a, &b, &c, &d, &r] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    for member in &all[1..] {
        common::join(&pki, &alice, &a, member, space).await;
    }
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let target = EffectTarget {
        effect_url: fake.effect_url(),
        lookup_url: Some(fake.outcome_url("")),
        declaration: ExternalDeclaration {
            durable_external_keys: true,
            external_lookup: true,
            external_retention: DurationMs::from_days(30),
            duplicate_tolerant: false,
        },
    };
    let network = loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let w = World {
        thread: alice.endpoint.space_info(space).await.unwrap().main_thread,
        system: HttpSystem::new(network, Limits::default(), target),
        clock,
        pki,
        broker,
        alice,
        bob,
        carol,
        dave,
        robot,
        a,
        b,
        c,
        d,
        r,
        space,
        fake,
    };
    // Of the people only Carol approves, so nobody hears anything as an approver by accident.
    for member in [&w.dave, &w.bob, &w.alice] {
        let held = w.alice.endpoint.authority_view(space, member.principal);
        let mut held: BTreeSet<Right> = held.await.unwrap().rights.into_iter().collect();
        assert!(held.remove(&Right::new("approval:sign").unwrap()));
        held.extend(rights(&[PAYOUT_E2, DEPLOY_E2, common::NOTIFY_E3]));
        w.rule(member, held, Vec::new()).await;
    }
    w.settle_growth().await;
    w
}

impl<C> World<C> {
    async fn rule(
        &self,
        member: &Member,
        rights: BTreeSet<Right>,
        export_grants: Vec<ExportGrant>,
    ) {
        let rules = AuthorityRules {
            rights: Some(rights),
            export_grants,
            ..Default::default()
        };
        let alice = &self.alice.endpoint;
        let ruled = alice.publish_authority(self.space, member.principal, rules);
        let ruled = self.a.wait_accepted(ruled.await.unwrap(), WAIT).await;
        self.through(ruled.unwrap()).await;
    }

    async fn settle_growth(&self) {
        for member in [&self.alice, &self.carol, &self.dave] {
            common::confirm_growth(member, self.space).await;
        }
        for agent in [&self.bob, &self.robot] {
            let agent = &agent.endpoint;
            agent.acknowledge_membership(self.space, None).await.ok();
        }
    }

    /// Wait until everybody who was there from the start has read up to `seq`.
    async fn through(&self, seq: Seq) {
        for member in [&self.alice, &self.bob, &self.carol, &self.dave, &self.robot] {
            read_to(member, self.space, seq).await;
        }
    }

    async fn item(&self, seq: Seq) -> rtk_proto::Deliver {
        let log = self.broker.log(self.space).await;
        let mut log = log.into_iter();
        log.find(|item| item.annotation.statement.seq == seq)
            .unwrap()
    }

    async fn at(&self, seq: Seq) -> MessageRef {
        self.item(seq).await.annotation.statement.message_ref()
    }

    async fn told(&self, seq: Seq) -> Audience {
        self.item(seq).await.header.statement.audience
    }

    /// Alice asks `to` alone for `op`, under the ID `request`.
    async fn asks(&self, request: RequestId, op: &str, args: Vec<u8>, to: &[&Member]) -> Seq {
        let alice = &self.alice.endpoint;
        let hour = DurationMs::from_hours(1);
        let needs = match op {
            "cross-post" => "declassify",
            op => op,
        };
        let capability =
            alice.grant_capability(self.space, alice.device_key(), rights(&[needs]), hour);
        let spec = RequestSpec {
            space: self.space,
            thread: self.thread,
            op: op.into(),
            args,
            capability: capability.await.unwrap(),
            deadline: alice.now().saturating_add(if op == common::NOTIFY_E3 {
                DurationMs::from_days(4)
            } else {
                hour
            }),
            parent: None,
            audience: only(to),
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        };
        let (sent, _) = alice.request_with_id(spec, request).await.unwrap();
        let asked = self.a.wait_accepted(sent, WAIT).await.unwrap();
        self.through(asked).await;
        asked
    }

    async fn asks_for_payout(&self, request: RequestId, amount: u32) -> Seq {
        let args = rtk_codec::to_vec(&amount).unwrap();
        self.asks(request, PAYOUT_E2, args, &[&self.bob]).await
    }

    /// Bob puts the question whether he may do what he was asked.
    async fn bob_asks(&self, request: RequestId) -> Seq {
        let bob = &self.bob.endpoint;
        let question = bob.approval_request(self.space, request).await.unwrap();
        let sent = bob.request_approval(question).await.unwrap();
        let sent = self.b.wait_accepted(sent, WAIT).await.unwrap();
        self.through(sent).await;
        sent
    }

    /// Dave's changed program puts what `question` asks, as `alter` changes it, to `audience`.
    async fn dave_asks(
        &self,
        question: Seq,
        audience: Audience,
        alter: impl FnOnce(&mut ApprovalRequestPayload),
    ) -> Seq {
        // He guessed the contents: what the real question says stands in for the guess.
        let question = self.at(question).await;
        let body = self.carol.endpoint.body(question).await.unwrap();
        let Payload::ApprovalRequest(mut asked) = body.payload else {
            panic!("a question");
        };
        alter(&mut asked);
        let payload = Payload::ApprovalRequest(asked);
        let mut compose = Compose::new(self.space, self.thread, payload);
        compose.audience = audience;
        let sent = self.dave.endpoint.send(compose).await.unwrap();
        let sent = self.d.wait_accepted(sent, WAIT).await.unwrap();
        self.through(sent).await;
        sent
    }

    /// A header like `like` under its request ID that Dave signed himself, in his own chain, made out
    /// to everybody.
    async fn dave_signs(&self, like: Seq) -> rtk_proto::SignedHeader {
        let (mut n, mut link) = (0, rtk_proto::ChainLink::GENESIS);
        for item in self.broker.log(self.space).await {
            if item.header.statement.sender_device == self.dave.device {
                n += 1;
                link = link.next(n, &item.header).unwrap();
            }
        }
        let mut header = self.item(like).await.header.statement;
        header.sender_device = self.dave.device;
        header.prev_link = link;
        header.audience = Audience::ThreadSubscribers;
        header.capability_ref = None;
        let key = rtk_crypto::KeyStore::signing_key(&*self.dave.keystore, rtk_sdk::DEVICE_KEY);
        rtk_proto::Signed::sign(header, &key.unwrap().unwrap()).unwrap()
    }

    async fn runs(
        &self,
        request: RequestId,
        system: &impl rtk_sdk::ExternalSystem,
    ) -> Result<EffectOutcome, SdkError> {
        let runner = EffectRunner::new(self.bob.endpoint.clone());
        let bob = &self.bob.endpoint;
        let claimed = bob.owned_claim_generation(self.space, request).await;
        if claimed.unwrap().is_none() {
            let claimed = runner.claim(&self.b, self.space, request, Generation(1));
            claimed.await.unwrap();
        }
        runner.run(&self.b, self.space, request, system).await
    }

    /// What `approver` sent in answer: every proof, answer and revocation, in order.
    async fn said(&self, approver: &Member) -> Vec<(&'static str, MessageRef, Audience)> {
        let mut said = Vec::new();
        for item in self.broker.log(self.space).await {
            if item.header.statement.sender_device != approver.device {
                continue;
            }
            let message = item.annotation.statement.message_ref();
            let Ok(body) = approver.endpoint.body(message).await else {
                continue;
            };
            let what = match body.payload {
                Payload::Approval(_) => "answer",
                Payload::Control(ControlPayload::Domain { name, .. }) => match name.as_str() {
                    "rtk-sdk.ceremony" => "proof",
                    "rtk-sdk.approval-revoke" => {
                        assert_eq!(
                            item.header.statement.claimed_state_change,
                            Some(rtk_proto::StateChange::RevokeApproval)
                        );
                        "revocation"
                    }
                    _ => continue,
                },
                _ => continue,
            };
            said.push((what, message, item.header.statement.audience));
        }
        said
    }

    async fn close(self) {
        for client in [self.a, self.b, self.c, self.d, self.r] {
            client.close().await;
        }
    }
}

async fn read_to(member: &Member, space: SpaceId, seq: Seq) {
    eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
}

async fn propose(approver: &Member, question: ApprovalRequest) -> Result<ProposalId, SdkError> {
    let until = approver.endpoint.now();
    let until = until.saturating_add(DurationMs::from_mins(20));
    let proposed = approver
        .endpoint
        .approve(question, ApprovalDecision::Approve, until);
    match proposed.await {
        Err(SdkError::CeremonyRequired(proposal)) => Ok(proposal),
        Err(error) => Err(error),
        Ok(_) => panic!("a human decision needs a ceremony"),
    }
}

async fn confirm(approver: &Member, client: &BrokerClient, proposal: ProposalId) -> Seq {
    let confirmed = common::confirmed(approver, proposal).await;
    let endpoint = &approver.endpoint;
    let sent = endpoint.approve_with_ceremony(proposal, confirmed).await;
    client.wait_accepted(sent.unwrap(), WAIT).await.unwrap()
}

/// The person behind `approver` says yes to the question in `asked`.
async fn answer(approver: &Member, client: &BrokerClient, asked: MessageRef) -> Seq {
    let question = approver.endpoint.approval_ask(asked).await.unwrap();
    let proposal = propose(approver, question).await.unwrap();
    confirm(approver, client, proposal).await
}

async fn shown(approver: &Member, space: SpaceId) -> Vec<Seq> {
    let asks = approver.endpoint.approval_asks(space).await.unwrap();
    asks.iter().map(|ask| ask.message.seq).collect()
}

/// `outsider` holds the header of `message` and nothing of what it says.
async fn cannot_read(outsider: &Member, message: MessageRef) {
    let row = outsider.endpoint.history_entry(message).await.unwrap();
    assert_eq!(row.unwrap().status, HistoryStatus::NotAddressed);
    assert!(outsider.endpoint.body(message).await.is_err());
}

fn done(ran: Result<EffectOutcome, SdkError>) {
    assert!(matches!(ran, Ok(EffectOutcome::Done { .. })), "{ran:?}");
}

/// An approver who joins the space now, with a client of their own.
async fn joins<C>(w: &World<C>, seed: u64) -> (Member, BrokerClient) {
    let erin = Member::enroll(&w.pki, seed, PrincipalKind::Human).await;
    for member in [&w.alice, &w.bob, &w.carol, &w.dave, &w.robot] {
        introduce(member, &erin).await;
    }
    let e = BrokerClient::start(erin.endpoint.clone(), w.broker.connector());
    e.connected(WAIT).await.unwrap();
    common::join(&w.pki, &w.alice, &w.a, &erin, w.space).await;
    w.through(w.alice.endpoint.space_info(w.space).await.unwrap().cursor)
        .await;
    w.settle_growth().await;
    (erin, e)
}

/// Bob starts nothing after a header that nobody signed. It may stand where a stop was, and nobody can
/// show him what it was. That the members ask each other about it frees nothing (§12.1, §14.5).
async fn stays_held<C>(w: &World<C>) {
    for member in [&w.alice, &w.bob, &w.carol] {
        assert!(
            member
                .endpoint
                .space_info(w.space)
                .await
                .unwrap()
                .agents_held
        );
        member.endpoint.request_state_confirmations().await.unwrap();
    }
    w.through(
        w.broker
            .log(w.space)
            .await
            .last()
            .unwrap()
            .annotation
            .statement
            .seq,
    )
    .await;
    let bob = w.bob.endpoint.space_info(w.space).await.unwrap();
    assert!(bob.agents_held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_requests_approval_stays_with_its_parties_and_the_people_who_approve() {
    let w = world(8100).await;
    let carol = &w.carol.endpoint;
    w.asks_for_payout(id(1), 5).await;
    let question = w.bob_asks(id(1)).await;
    let guess = w
        .dave_asks(question, Audience::ThreadSubscribers, |_| {})
        .await;

    // Dave cannot know of the request, so his question is none.
    assert_eq!(shown(&w.carol, w.space).await, [question]);
    let refused = carol.approval_ask(w.at(guess).await).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);

    // An answer that was taken back counts for nothing, and the next one does.
    let first = answer(&w.carol, &w.c, w.at(question).await).await;
    assert!(shown(&w.carol, w.space).await.is_empty());
    w.through(first).await;
    let first = w.at(first).await;
    assert!(carol.revoke_approval(first, &w.c).await.unwrap());
    w.through(carol.space_info(w.space).await.unwrap().cursor)
        .await;
    let refused = w.runs(id(1), &w.system).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    w.clock.advance(DurationMs::from_secs(1));
    let second = answer(&w.carol, &w.c, w.at(question).await).await;
    w.through(second).await;
    done(w.runs(id(1), &w.system).await);
    assert_eq!(w.fake.counts().performed, 1);

    // The robot approves other things, and a person has to decide this.
    let three = only(&[&w.alice, &w.bob, &w.carol]);
    assert_eq!(w.told(question).await, three);
    let mut heard = vec![w.at(question).await];
    let said = w.said(&w.carol).await;
    let what: Vec<_> = said.iter().map(|(what, ..)| *what).collect();
    assert_eq!(what, ["proof", "answer", "revocation", "proof", "answer"]);
    for (what, message, audience) in said {
        assert_eq!(audience, three, "{what}");
        heard.push(message);
    }
    for message in heard {
        for other in [&w.dave, &w.robot] {
            cannot_read(other, message).await;
        }
        for party in [&w.alice, &w.bob] {
            party.endpoint.body(message).await.unwrap();
        }
    }
    w.close().await;
}

/// Erin came after the requests and holds nothing of them. What she answers is the question she
/// opened, whatever else stands under its ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approver_who_came_later_answers_whoever_that_question_was_put_to() {
    let w = world(8200).await;
    let everybody = || Audience::ThreadSubscribers;
    let mut asked = Vec::new();
    for n in 1..=5 {
        asked.push(w.asks_for_payout(id(n), n.into()).await);
    }
    let (erin, e) = joins(&w, 8210).await;
    let mut questions = Vec::new();
    let mut answers = Vec::new();

    // Nothing in the way.
    questions.push(w.bob_asks(id(1)).await);
    read_to(&erin, w.space, questions[0]).await;
    answers.push(answer(&erin, &e, w.at(questions[0]).await).await);

    // Dave put the same to everybody before she answers.
    questions.push(w.bob_asks(id(2)).await);
    let guess = w.dave_asks(questions[1], everybody(), |_| {}).await;
    read_to(&erin, w.space, guess).await;
    answers.push(answer(&erin, &e, w.at(questions[1]).await).await);

    // And while her person makes up their mind.
    questions.push(w.bob_asks(id(3)).await);
    read_to(&erin, w.space, questions[2]).await;
    let question = erin.endpoint.approval_ask(w.at(questions[2]).await).await;
    let proposal = propose(&erin, question.unwrap()).await.unwrap();
    let guess = w.dave_asks(questions[2], everybody(), |_| {}).await;
    read_to(&erin, w.space, guess).await;
    answers.push(confirm(&erin, &e, proposal).await);

    // The server lets a header that Dave signed stand under the ID.
    let signed = w.dave_signs(asked[3]).await;
    let signed = w.broker.sequence_header(w.space, signed).await;
    read_to(&erin, w.space, signed).await;
    questions.push(w.bob_asks(id(4)).await);
    read_to(&erin, w.space, questions[3]).await;
    answers.push(answer(&erin, &e, w.at(questions[3]).await).await);

    // What she approved, runs.
    w.through(*answers.last().unwrap()).await;
    for n in 1..=4 {
        done(w.runs(id(n), &w.system).await);
    }
    assert_eq!(w.fake.counts().performed, 4);

    // And one that nobody signed.
    let mut forged = w.item(asked[4]).await.header;
    forged.statement.audience = everybody();
    let forged = w.broker.sequence_header(w.space, forged).await;
    read_to(&erin, w.space, forged).await;
    questions.push(w.bob_asks(id(5)).await);
    read_to(&erin, w.space, questions[4]).await;
    answers.push(answer(&erin, &e, w.at(questions[4]).await).await);

    let concerned = only(&[&w.alice, &w.bob, &w.carol, &erin]);
    for (n, question) in questions.iter().enumerate() {
        assert_eq!(w.told(*question).await, concerned, "question {}", n + 1);
    }
    let said = w.said(&erin).await;
    assert_eq!(said.len(), 2 * answers.len());
    let astray = said.iter().enumerate();
    let astray = astray.filter(|(_, (.., audience))| *audience != concerned);
    let astray: Vec<_> = astray.map(|(n, said)| (n / 2 + 1, said.0)).collect();
    assert_eq!(astray, [], "answers and proofs, by question");
    for (_, message, _) in said {
        read_to(&w.robot, w.space, message.seq).await;
        cannot_read(&w.robot, message).await;
    }
    w.through(*answers.last().unwrap()).await;
    stays_held(&w).await;
    // The fifth she approved as well, and it waits.
    let runner = EffectRunner::new(w.bob.endpoint.clone());
    let claimed = runner.claim(&w.b, w.space, id(5), Generation(1)).await;
    assert_eq!(claimed.unwrap_err().outcome(), Outcome::PolicyDenied);
    assert_eq!(w.fake.counts().performed, 4);
    e.close().await;
    w.close().await;
}

/// The scope of a cross-post names the message it copies, and so says nothing of who was asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_cross_post_is_asked_about_as_privately() {
    let w = world(8300).await;
    let (alice, bob) = (&w.alice.endpoint, &w.bob.endpoint);
    let destination = bob
        .create_space(w.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let audience = BTreeSet::from([w.bob.principal]);
    let held = alice.authority_view(w.space, w.bob.principal).await;
    let mut held: BTreeSet<Right> = held.unwrap().rights.into_iter().collect();
    held.extend(rights(&["declassify"]));
    let grant = ExportGrant {
        right: Right::new("declassify").unwrap(),
        source_thread: Some(w.thread),
        destination,
        audience: audience.clone(),
        issued_at: w.pki.now(),
        expiry: w.pki.now().saturating_add(DurationMs::from_hours(1)),
    };
    w.rule(&w.bob, held, vec![grant]).await;
    let consent = alice.publish_derivative_consent(w.space, DerivativeValue::Allow);
    let consent = w.a.wait_accepted(consent.await.unwrap(), WAIT).await;
    w.through(consent.unwrap()).await;

    let mut earlier = None;
    for request in [id(1), id(2)] {
        let text = TextPayload {
            text: "to be copied".into(),
            supersedes: None,
        };
        let mut source = Compose::new(w.space, w.thread, Payload::Text(text));
        source.derivative_policy.cross_post = DerivativeValue::Allow;
        let source = alice.send(source).await.unwrap();
        let source = w.a.wait_accepted(source, WAIT).await.unwrap();
        w.through(source).await;
        let plan = ExportSelection {
            separate_export: false,
            sources: vec![w.at(source).await],
            destination,
            thread: bob.space_info(destination).await.unwrap().main_thread,
            selection_rule: "the explicitly selected source".into(),
            audience: audience.clone(),
            projection: false,
        };
        let args = rtk_codec::to_vec(&plan).unwrap();
        let forged = earlier.is_some();
        if let Some(earlier) = earlier {
            // The server lets a header that nobody signed stand under the ID before the request.
            let mut header = w.item(earlier).await.header;
            header.statement.request_id = request;
            header.statement.ancestry_digest = rtk_proto::AncestryDigest::root(&w.space, &request);
            header.statement.audience = Audience::ThreadSubscribers;
            let at = w.broker.sequence_header(w.space, header).await;
            w.through(at).await;
        }
        earlier = Some(w.asks(request, "cross-post", args, &[&w.bob]).await);
        let question = w.bob_asks(request).await;
        let asked = bob.approval_request(w.space, request).await.unwrap();
        let ApprovalScope::Resolved(scope) = asked.scope else {
            panic!("a cross-post names what it copies");
        };
        assert_eq!(scope[0].0, source);
        let answered = answer(&w.carol, &w.c, w.at(question).await).await;
        w.through(answered).await;
        let three = only(&[&w.alice, &w.bob, &w.carol]);
        assert_eq!(w.told(question).await, three, "forged first: {forged}");
        cannot_read(&w.dave, w.at(question).await).await;
        for (what, message, audience) in w.said(&w.carol).await {
            assert_eq!(audience, three, "{what}, forged first: {forged}");
            cannot_read(&w.dave, message).await;
        }
        if forged {
            // The first ran. This one was answered alike and waits.
            stays_held(&w).await;
        } else {
            let system = bob.export_system(plan).await.unwrap();
            done(w.runs(request, &system).await);
        }
    }
    w.close().await;
}

/// Where no person has to decide, an agent that approves is asked as well, and the answer needs no
/// ceremony.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_without_a_ceremony_goes_to_the_same_members() {
    let w = world(8400).await;
    let carol = &w.carol.endpoint;
    let concerned = only(&[&w.alice, &w.bob, &w.carol, &w.robot]);
    let until = carol.now().saturating_add(DurationMs::from_mins(20));
    let args = |amount: u32| rtk_codec::to_vec(&amount).unwrap();

    // Carol was asked too, so she holds the request, and nobody puts a question.
    let parties = [&w.bob, &w.carol];
    w.asks(id(1), DEPLOY_E2, args(1), &parties).await;
    let held = carol.approval_request(w.space, id(1)).await.unwrap();
    let as_party = carol.approve(held, ApprovalDecision::Approve, until).await;
    let as_party = w.c.wait_accepted(as_party.unwrap(), WAIT).await.unwrap();

    // Bob alone was asked, and puts the question.
    w.asks(id(2), DEPLOY_E2, args(2), &[&w.bob]).await;
    let question = w.bob_asks(id(2)).await;
    let message = w.at(question).await;
    let Payload::ApprovalRequest(read) = carol.body(message).await.unwrap().payload else {
        panic!("a question");
    };
    let read = ApprovalRequest {
        question: Some(message),
        space: w.space,
        thread: w.thread,
        request: read.request_id,
        request_generation: read.request_generation,
        op: read.op,
        args: read.args,
        scope: read.scope,
    };
    let as_asked = carol.approve(read, ApprovalDecision::Approve, until).await;
    let as_asked = w.c.wait_accepted(as_asked.unwrap(), WAIT).await.unwrap();
    w.through(as_asked).await;

    for seq in [as_party, question, as_asked] {
        assert_eq!(w.told(seq).await, concerned);
        cannot_read(&w.dave, w.at(seq).await).await;
    }
    for n in [1, 2] {
        done(w.runs(id(n), &w.system).await);
    }
    assert_eq!(w.fake.counts().performed, 2);
    w.close().await;
}

/// Where nothing this device validated says who may hear of it, it says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_names_no_audience_is_refused_and_sends_nothing() {
    let w = world(8500).await;
    let (bob, carol) = (&w.bob.endpoint, &w.carol.endpoint);
    w.asks_for_payout(id(1), 5).await;
    let question = w.bob_asks(id(1)).await;
    let held = bob.approval_request(w.space, id(1)).await.unwrap();
    let asked = carol.approval_ask(w.at(question).await).await.unwrap();
    let before = w.broker.log(w.space).await.len();
    let other = rtk_codec::to_vec(&6_u32).unwrap();

    let not_held = ApprovalRequest {
        request: id(2),
        ..held.clone()
    };
    let changed = ApprovalRequest {
        args: other.clone(),
        ..held.clone()
    };
    // Nothing but a bridge or a webhook covers future messages.
    let standing = ApprovalRequest {
        scope: ApprovalScope::Standing {
            selector: "all".into(),
            reach_bound: 1,
            expiry: bob.now().saturating_add(DurationMs::from_hours(1)),
        },
        ..held
    };
    for (question, outcome) in [
        (not_held, Outcome::NotFound),
        (changed, Outcome::TargetMismatch),
        (standing, Outcome::TargetMismatch),
    ] {
        let refused = bob.request_approval(question).await.unwrap_err();
        assert_eq!(refused.outcome(), outcome);
    }

    let unasked = ApprovalRequest {
        question: None,
        ..asked.clone()
    };
    let changed = ApprovalRequest {
        args: other,
        ..asked.clone()
    };
    let elsewhere = ApprovalRequest {
        question: Some(MessageRef {
            seq: Seq(question.0 + 100),
            ..w.at(question).await
        }),
        ..asked.clone()
    };
    for (question, outcome) in [
        (unasked, Outcome::NotFound),
        (changed, Outcome::TargetMismatch),
        (elsewhere, Outcome::NotVisible),
    ] {
        let refused = propose(&w.carol, question).await.unwrap_err();
        assert_eq!(refused.outcome(), outcome);
    }

    // A proposal that does not say who hears of it, as a build before this one left them.
    let proposal = propose(&w.carol, asked).await.unwrap();
    let confirmed = common::confirmed(&w.carol, proposal).await;
    let row = proposal.as_bytes().to_vec();
    let lost = damage::DamagedBody::taken_out(&w.carol, "approval-audience", row);
    let refused = carol.approve_with_ceremony(proposal, confirmed.clone());
    assert_eq!(refused.await.unwrap_err().outcome(), Outcome::NotFound);
    for member in [&w.bob, &w.carol] {
        assert!(member.endpoint.outbox_batch(16).await.unwrap().is_empty());
    }
    assert_eq!(w.broker.log(w.space).await.len(), before);
    lost.lift();
    let sent = carol.approve_with_ceremony(proposal, confirmed).await;
    let sent = w.c.wait_accepted(sent.unwrap(), WAIT).await.unwrap();
    w.through(sent).await;
    done(w.runs(id(1), &w.system).await);
    w.close().await;
}

/// Dave asks Erin things of his own under the request's ID. She came later and cannot tell that he is
/// no party. Her answers to him leave Bob's question open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_to_somebody_elses_question_leaves_the_real_one_open() {
    let w = world(8600).await;
    w.asks_for_payout(id(1), 5).await;
    let (erin, e) = joins(&w, 8610).await;
    let real = w.bob_asks(id(1)).await;
    let elsewhere =
        ApprovalScope::Resolved(vec![(Seq(1), rtk_types::HeaderDigest::from_bytes([1; 32]))]);
    let other_scope = w
        .dave_asks(real, Audience::ThreadSubscribers, |asked| {
            asked.scope = elsewhere;
        })
        .await;
    let same = w.dave_asks(real, only(&[&erin]), |_| {}).await;
    read_to(&erin, w.space, same).await;
    assert_eq!(shown(&erin, w.space).await, [real, other_scope, same]);
    let answered = answer(&erin, &e, w.at(other_scope).await).await;
    read_to(&erin, w.space, answered).await;
    assert_eq!(shown(&erin, w.space).await, [real, same]);
    let answered = answer(&erin, &e, w.at(same).await).await;
    read_to(&erin, w.space, answered).await;
    assert_eq!(shown(&erin, w.space).await, [real]);
    w.through(answered).await;
    let refused = w.runs(id(1), &w.system).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);

    w.clock.advance(DurationMs::from_secs(1));
    let answered = answer(&erin, &e, w.at(real).await).await;
    w.through(answered).await;
    read_to(&erin, w.space, answered).await;
    assert!(shown(&erin, w.space).await.is_empty());
    done(w.runs(id(1), &w.system).await);
    e.close().await;
    w.close().await;
}

#[cfg(feature = "surface")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preview_binds_the_question_and_status_follows_signed_answers() {
    use rtk_api::dto::{
        ApprovalAudience, ApprovalDecisionRequest, ApprovalDecisionView, RequestRef,
    };
    let w = world(8900).await;
    let bob = &w.bob.endpoint;
    let carol = &w.carol.endpoint;
    let target = RequestRef {
        space: w.space,
        request: id(1),
    };
    w.asks_for_payout(id(1), 5).await;
    let before = bob.approval_status(target.clone()).await.unwrap();
    let ApprovalAudience::Principals(recipients) = &before.ask.audience else {
        panic!("private question")
    };
    assert_eq!(
        recipients.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([w.alice.principal, w.bob.principal, w.carol.principal])
    );
    assert_eq!(before.approvers, [w.carol.principal]);
    assert!(before.ceremony_required && before.questions.is_empty() && before.answers.is_empty());
    let mut wrong = before.ask.clone();
    wrong.audience = ApprovalAudience::Principals(vec![w.bob.principal]);
    assert_eq!(
        bob.ask_approval(wrong).await.unwrap_err().outcome(),
        Outcome::CasConflict
    );
    let sent = bob.ask_approval(before.ask).await.unwrap();
    let seq = w.b.wait_accepted(sent, WAIT).await.unwrap();
    w.through(seq).await;
    let message = w.at(seq).await;
    assert_eq!(
        bob.approval_status(target.clone()).await.unwrap().questions,
        [message]
    );
    let direct = ApprovalDecisionRequest {
        message,
        decision: ApprovalDecisionView::Approve,
    };
    assert_eq!(
        carol.decide_approval(direct).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let seq = answer(&w.carol, &w.c, message).await;
    w.through(seq).await;
    let status = bob.approval_status(target.clone()).await.unwrap();
    assert_eq!(status.answers.len(), 1);
    assert_eq!(status.answers[0].decision, ApprovalDecisionView::Approve);
    assert_eq!(status.answers[0].approver, w.carol.principal);
    assert!(
        carol
            .revoke_approval(status.answers[0].message, &w.c)
            .await
            .unwrap()
    );
    w.through(carol.space_info(w.space).await.unwrap().cursor)
        .await;
    assert!(
        bob.approval_status(target)
            .await
            .unwrap()
            .answers
            .is_empty()
    );

    let target = RequestRef {
        space: w.space,
        request: id(2),
    };
    w.asks(
        id(2),
        DEPLOY_E2,
        rtk_codec::to_vec(&7u32).unwrap(),
        &[&w.bob],
    )
    .await;
    let before = bob.approval_status(target.clone()).await.unwrap();
    assert!(!before.ceremony_required);
    let sent = bob.ask_approval(before.ask).await.unwrap();
    let seq = w.b.wait_accepted(sent, WAIT).await.unwrap();
    w.through(seq).await;
    let refusal = ApprovalDecisionRequest {
        message: w.at(seq).await,
        decision: ApprovalDecisionView::Reject,
    };
    let sent = carol.decide_approval(refusal).await.unwrap();
    let seq = w.c.wait_accepted(sent, WAIT).await.unwrap();
    w.through(seq).await;
    let status = bob.approval_status(target).await.unwrap();
    assert_eq!(status.answers.len(), 1);
    assert_eq!(status.answers[0].decision, ApprovalDecisionView::Reject);
    assert_eq!(status.answers[0].message, w.at(seq).await);
    w.close().await;
}

/// A terminal refusal of the proof must leave a way to finish the decision (§6.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_review_refused_proof_keeps_the_question_open() {
    let mut w = world(8700).await;
    w.asks_for_payout(id(1), 5).await;
    let question = w.bob_asks(id(1)).await;
    let message = w.at(question).await;
    let carol = &w.carol.endpoint;
    let ask = carol.approval_ask(message).await.unwrap();
    let proposal = propose(&w.carol, ask).await.unwrap();
    let signed = common::confirmed(&w.carol, proposal).await;
    w.c.close().await;
    let answer_id = carol.approve_with_ceremony(proposal, signed).await.unwrap();
    let batch = carol.outbox_batch(1).await.unwrap();
    let proof = batch[0].0;
    assert_ne!(proof, answer_id);
    assert_eq!(batch[0].1.header.statement.kind, rtk_types::Kind::Control);
    w.broker.refuse_sends(1, Outcome::PolicyDenied);
    w.c = BrokerClient::start(carol.clone(), w.broker.connector());
    w.c.connected(WAIT).await.unwrap();
    let refused = w.c.wait_accepted(proof, WAIT).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    let result = w.c.wait_accepted(answer_id, WAIT).await;
    if let Ok(seq) = &result {
        w.through(*seq).await;
    }
    let seen = shown(&w.carol, w.space).await;
    let sent = w.said(&w.carol).await;
    assert_eq!(
        result.as_ref().unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert!(sent.is_empty(), "{sent:?}");
    let ran = w.runs(id(1), &w.system).await;
    assert!(ran.is_err(), "{ran:?}");
    assert_eq!(w.fake.counts().performed, 0);
    assert_eq!(
        seen,
        [question],
        "answer {result:?}, sent {sent:?}, run {ran:?}"
    );
    w.clock.advance(DurationMs::from_secs(1));
    let sent = answer(&w.carol, &w.c, message).await;
    w.through(sent).await;
    done(w.runs(id(1), &w.system).await);
    assert_eq!(w.fake.counts().performed, 1);
    w.close().await;
}

/// A device back online reads the whole exchange before it tries to act (§6.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_review_executor_returns_after_revocation() {
    let mut w = world(8800).await;
    w.asks_for_payout(id(1), 5).await;
    let question = w.bob_asks(id(1)).await;
    let message = w.at(question).await;
    w.b.close().await;
    let carol = &w.carol.endpoint;
    let ask = carol.approval_ask(message).await.unwrap();
    let proposal = propose(&w.carol, ask).await.unwrap();
    let signed = common::confirmed(&w.carol, proposal).await;
    let first = carol.approve_with_ceremony(proposal, signed).await.unwrap();
    w.c.wait_accepted(first, WAIT).await.unwrap();
    let answer_ref = carol.sent_ref(first).await.unwrap();
    assert!(
        w.carol
            .endpoint
            .revoke_approval(answer_ref, &w.c)
            .await
            .unwrap()
    );
    w.c.read_through(w.space, WAIT).await.unwrap();
    w.b = BrokerClient::start(w.bob.endpoint.clone(), w.broker.connector());
    w.b.connected(WAIT).await.unwrap();
    w.b.read_through(w.space, WAIT).await.unwrap();
    let sent = w.said(&w.carol).await;
    let kinds: Vec<_> = sent.iter().map(|item| item.0).collect();
    assert_eq!(kinds, ["proof", "answer", "revocation"]);
    for (_, reference, _) in sent {
        w.bob.endpoint.body(reference).await.unwrap();
    }
    let refused = w.runs(id(1), &w.system).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert_eq!(w.fake.counts().performed, 0);
    w.clock.advance(DurationMs::from_secs(1));
    let second = answer(&w.carol, &w.c, message).await;
    w.through(second).await;
    done(w.runs(id(1), &w.system).await);
    assert_eq!(w.fake.counts().performed, 1);
    w.close().await;
}

/// A new approver joins and Bob asks again. Opening both questions in the same
/// clock tick must leave the later question answerable for everyone asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_review_repeated_questions_keep_their_own_recipients() {
    use rtk_env::{Clock, ManualClock};
    let frozen = ManualClock::new(common::OffClock::new(-1_800_000).now());
    let w = with_clock(8900, frozen).await;
    w.asks_for_payout(id(1), 5).await;
    let earlier = w.bob_asks(id(1)).await;
    let (erin, e) = joins(&w, 8910).await;
    let later = w.bob_asks(id(1)).await;
    read_to(&erin, w.space, later).await;
    let expected = only(&[&w.alice, &w.bob, &w.carol, &erin]);
    assert_eq!(w.told(earlier).await, only(&[&w.alice, &w.bob, &w.carol]));
    assert_eq!(w.told(later).await, expected);
    let carol = &w.carol.endpoint;
    let current = carol.approval_ask(w.at(later).await).await.unwrap();
    let previous = carol.approval_ask(w.at(earlier).await).await.unwrap();
    let pending = propose(&w.carol, current).await.unwrap();
    let same = carol.approval_ask(w.at(later).await).await.unwrap();
    assert_eq!(propose(&w.carol, same).await.unwrap(), pending);
    let other = propose(&w.carol, previous).await;
    assert_eq!(other.as_ref().unwrap_err().outcome(), Outcome::CasConflict);
    let seq = confirm(&w.carol, &w.c, pending).await;
    read_to(&erin, w.space, seq).await;
    w.through(seq).await;
    let sent = w.said(&w.carol).await;
    assert_eq!(sent.len(), 2);
    for (kind, reference, audience) in sent {
        assert_eq!(
            audience, expected,
            "{kind}, pending {pending:?}, other {other:?}"
        );
        erin.endpoint.body(reference).await.unwrap();
    }
    done(w.runs(id(1), &w.system).await);
    e.close().await;
    w.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_review_excludes_the_requester_not_the_worker() {
    let w = world(9100).await;
    let alice = &w.alice.endpoint;
    let mut rights: BTreeSet<_> = alice
        .authority_view(w.space, w.alice.principal)
        .await
        .unwrap()
        .rights
        .into_iter()
        .collect();
    rights.insert(Right::new("approval:sign").unwrap());
    w.rule(&w.alice, rights, Vec::new()).await;
    w.asks(
        id(1),
        PAYOUT_E2,
        rtk_codec::to_vec(&5u32).unwrap(),
        &[&w.carol],
    )
    .await;
    let carol = &w.carol.endpoint;
    let ask = carol.approval_request(w.space, id(1)).await.unwrap();
    let sent = carol.request_approval(ask).await.unwrap();
    let seq = w.c.wait_accepted(sent, WAIT).await.unwrap();
    w.through(seq).await;
    let question = w.at(seq).await;
    let listed = (
        shown(&w.alice, w.space).await,
        shown(&w.carol, w.space).await,
    );
    let direct = (
        alice.approval_ask(question).await,
        carol.approval_ask(question).await,
    );
    assert_eq!(
        listed,
        (vec![], vec![seq]),
        "direct access: {:?}",
        (direct.0.is_ok(), direct.1.is_ok())
    );
    assert_eq!(direct.0.unwrap_err().outcome(), Outcome::PolicyDenied);
    let pending = propose(&w.carol, direct.1.unwrap()).await.unwrap();
    let signed = confirm(&w.carol, &w.c, pending).await;
    w.through(signed).await;
    assert!(shown(&w.carol, w.space).await.is_empty());

    #[cfg(feature = "surface")]
    {
        use rtk_api::dto::{ApprovalDecisionRequest, ApprovalDecisionView, RequestRef};
        let target = RequestRef {
            space: w.space,
            request: id(2),
        };
        w.asks(
            target.request,
            DEPLOY_E2,
            rtk_codec::to_vec(&6u32).unwrap(),
            &[&w.carol],
        )
        .await;
        let preview = carol.approval_status(target.clone()).await.unwrap();
        assert!(preview.approvers.contains(&w.carol.principal));
        assert!(!preview.approvers.contains(&w.alice.principal));
        let queued = carol.ask_approval(preview.ask).await.unwrap();
        let asked = w.c.wait_accepted(queued, WAIT).await.unwrap();
        w.through(asked).await;
        let decision = ApprovalDecisionRequest {
            message: w.at(asked).await,
            decision: ApprovalDecisionView::Reject,
        };
        let refused = alice.decide_approval(decision.clone()).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied);
        let queued = carol.decide_approval(decision).await.unwrap();
        w.through(w.c.wait_accepted(queued, WAIT).await.unwrap())
            .await;
        let observed = alice.approval_status(target).await.unwrap();
        assert_eq!(observed.answers.len(), 1);
        assert_eq!(observed.answers[0].approver, w.carol.principal);
        assert_eq!(observed.answers[0].decision, ApprovalDecisionView::Reject);
    }
    w.close().await;
}

/// An older sender could sequence the answer alone. Missing evidence leaves the work visible.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delivery_review_answer_without_evidence_is_still_open() {
    let w = world(9200).await;
    w.asks_for_payout(id(1), 5).await;
    let question = w.bob_asks(id(1)).await;
    let seq = answer(&w.carol, &w.c, w.at(question).await).await;
    w.through(seq).await;
    assert!(shown(&w.carol, w.space).await.is_empty());
    let Payload::Approval(signed) = w
        .carol
        .endpoint
        .body(w.at(seq).await)
        .await
        .unwrap()
        .payload
    else {
        panic!("expected answer")
    };
    let lost = damage::DamagedBody::taken_out(
        &w.carol,
        "ceremony-evidence",
        signed.digest().unwrap().0.to_vec(),
    );
    let open = shown(&w.carol, w.space).await;
    lost.lift();
    assert_eq!(open, [question]);
    assert!(shown(&w.carol, w.space).await.is_empty());
    w.close().await;
}

/// Somebody offline sends by writing a bundle (§5.1): what they decided and what they wrote after it
/// all travel in that one file, the proof before the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_given_offline_leaves_with_its_proof_in_one_bundle() {
    let mut w = world(9100).await;
    w.asks_for_payout(id(1), 5).await;
    let question = w.bob_asks(id(1)).await;
    let question = w.at(question).await;
    let carol = &w.carol.endpoint;
    let ask = carol.approval_ask(question).await.unwrap();
    let proposal = propose(&w.carol, ask).await.unwrap();
    let signed = common::confirmed(&w.carol, proposal).await;
    w.c.close().await;
    let answer = carol.approve_with_ceremony(proposal, signed).await.unwrap();
    carol
        .send_text(w.space, w.thread, "written after it".into())
        .await
        .unwrap();

    let files = carol
        .export_bundle(w.space, Seq(u64::MAX), 4 * 1024 * 1024, 128)
        .await
        .unwrap();
    let mut left = Vec::new();
    for file in files {
        let bundle = rtk_proto::UnverifiedBundle::decode(&file).unwrap();
        let bundle = bundle.verify(&carol.device_key()).unwrap();
        for item in bundle.items() {
            if let rtk_proto::BundleItem::SignedOutbound(send) = item {
                left.push(send.statement.header.statement.kind.clone());
            }
        }
    }
    use rtk_types::Kind;
    assert_eq!(left, [Kind::Control, Kind::Approval, Kind::Text]);

    w.c = BrokerClient::start(carol.clone(), w.broker.connector());
    let answered = w.c.wait_accepted(answer, WAIT).await.unwrap();
    w.through(answered).await;
    done(w.runs(id(1), &w.system).await);
    w.close().await;
}

/// Carol is no party to the request and holds only the question. Once the operation has run, the
/// question asks for nothing, also after her answer has expired. The second one is still open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_question_whose_request_closed_does_not_come_back_when_the_answer_expires() {
    let w = world(9200).await;
    w.asks_for_payout(id(1), 5).await;
    w.asks_for_payout(id(2), 6).await;
    let first = w.bob_asks(id(1)).await;
    let second = w.bob_asks(id(2)).await;
    assert_eq!(shown(&w.carol, w.space).await, [first, second]);
    let answered = answer(&w.carol, &w.c, w.at(first).await).await;
    w.through(answered).await;
    done(w.runs(id(1), &w.system).await);
    let ran = w.bob.endpoint.space_info(w.space).await.unwrap().cursor;
    w.through(ran).await;
    assert_eq!(shown(&w.carol, w.space).await, [second]);

    // `propose` lets an answer stand for twenty minutes, and the requests for an hour.
    w.clock.advance(DurationMs::from_mins(21));
    assert_eq!(shown(&w.carol, w.space).await, [second]);
    w.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_e3_approval_waits_for_controllers() {
    let w = world(8681).await;
    w.broker
        .serve_journal_pages(common::broker::JournalPage::Kept);
    w.asks(
        id(8),
        common::NOTIFY_E3,
        rtk_codec::to_vec(&1u32).unwrap(),
        &[&w.bob, &w.robot],
    )
    .await;
    let agent = &w.robot.endpoint;
    let question = agent.approval_request(w.space, id(8)).await.unwrap();
    // Shorter than the objection window: the endpoint adds the time that one key waits.
    let until = agent.now().saturating_add(DurationMs::from_mins(10));
    let approve = async || {
        agent
            .approve(question.clone(), ApprovalDecision::Approve, until)
            .await
    };
    let Err(SdkError::CeremonyRequired(proposal)) = approve().await else {
        panic!("controller approval required")
    };
    let shown = agent.proposal(proposal).await.unwrap();
    let rtk_sdk::TypedDecision::HumanApproval(value) =
        rtk_sdk::proposal_decision(&shown.proposal).unwrap()
    else {
        panic!("typed approval")
    };
    let statement = rtk_proto::ControllerStatement {
        principal: w.robot.principal,
        body: value.approval.controller_body(&value.schema).unwrap(),
        signed_at: agent.now(),
    };
    let signed = rtk_proto::SignedControllerStatement::sign_ed25519(
        statement,
        &[&common::controller_key(w.robot.principal)],
    )
    .unwrap();
    assert!(matches!(
        agent
            .submit_controller_statement(&w.r, signed)
            .await
            .unwrap(),
        rtk_sdk::ControllerWrite::Pending(_)
    ));
    agent.sync_identity(&w.r).await.unwrap();
    assert!(matches!(approve().await,Err(SdkError::CeremonyRequired(id)) if id==proposal));
    assert!(w.said(&w.robot).await.is_empty());
    w.clock.advance(DurationMs::from_hours(73));
    agent.apply_feeds(w.pki.feeds(2)).await.unwrap();
    // Elapsed local time proves no negative. The signed terminal page does.
    assert!(matches!(approve().await,Err(SdkError::CeremonyRequired(id)) if id==proposal));
    agent.sync_identity(&w.r).await.unwrap();
    let sent = approve().await.unwrap();
    w.r.wait_accepted(sent, WAIT).await.unwrap();
    assert_eq!(w.said(&w.robot).await.len(), 1);
    w.close().await;
}

#[cfg(feature = "surface")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn managed_decide_sends_the_exact_two_key_decision() {
    let w = world(8680).await;
    w.broker
        .serve_journal_pages(common::broker::JournalPage::Kept);
    w.asks(
        id(8),
        common::NOTIFY_E3,
        rtk_codec::to_vec(&1u32).unwrap(),
        &[&w.bob, &w.robot],
    )
    .await;
    let asked = w.bob_asks(id(8)).await;
    let input = rtk_api::dto::ApprovalDecisionRequest {
        message: w.at(asked).await,
        decision: rtk_api::dto::ApprovalDecisionView::Approve,
    };
    let agent = &w.robot.endpoint;
    let Err(SdkError::CeremonyRequired(proposal_id)) = agent.decide_approval(input.clone()).await
    else {
        panic!("an agent device alone cannot approve an E3 operation");
    };
    let shown = agent.proposal(proposal_id).await.unwrap();
    assert!(shown.text.contains(common::NOTIFY_E3));
    assert!(shown.proposal.expiry > agent.now().saturating_add(DurationMs::from_hours(72)));
    let rtk_sdk::TypedDecision::HumanApproval(value) =
        rtk_sdk::proposal_decision(&shown.proposal).unwrap()
    else {
        panic!("typed approval")
    };
    assert!(w.said(&w.robot).await.is_empty());
    let controllers = common::controller_keys(w.robot.principal);
    let statement = rtk_proto::ControllerStatement {
        principal: w.robot.principal,
        body: value.approval.controller_body(&value.schema).unwrap(),
        signed_at: agent.now(),
    };
    let signed = rtk_proto::SignedControllerStatement::sign_ed25519(
        statement,
        &[&controllers[0], &controllers[1]],
    )
    .unwrap();
    assert!(matches!(
        agent
            .submit_controller_statement(&w.r, signed)
            .await
            .unwrap(),
        rtk_sdk::ControllerWrite::Applied
    ));
    agent.sync_identity(&w.r).await.unwrap();
    let sent = agent.decide_approval(input).await.unwrap();
    let seq = w.r.wait_accepted(sent, WAIT).await.unwrap();
    w.through(seq).await;
    let answer = w.bob.endpoint.body(w.at(seq).await).await.unwrap();
    assert!(
        matches!(answer.payload, Payload::Approval(signed) if signed.statement == value.approval)
    );
    let trace = agent
        .explain_metadata(rtk_explain::explain::Target::Controller(w.robot.principal))
        .await
        .unwrap();
    let detail = serde_json::to_value(trace.detail()).unwrap();
    let actions = detail["controller"]["actions"].as_array().unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0]["signers"].as_array().unwrap().len(), 2);
    assert_eq!(
        actions[0]["action"]["approval"]["request"],
        serde_json::json!(value.approval.request_id)
    );
    assert_eq!(actions[0]["sequence"], serde_json::json!(seq));
    // Whoever carries it out reads the controllers' decision in the agent's journal itself.
    w.bob.endpoint.sync_member_identities(&w.b).await.unwrap();
    done(w.runs(id(8), &w.system).await);

    // A changed program sends what the controllers were asked, signed by the agent's device alone.
    w.asks(
        id(9),
        common::NOTIFY_E3,
        rtk_codec::to_vec(&2u32).unwrap(),
        &[&w.bob, &w.robot],
    )
    .await;
    let question = agent.approval_request(w.space, id(9)).await.unwrap();
    let proposal = propose(&w.robot, question).await.unwrap();
    let held = agent.proposal(proposal).await.unwrap().proposal;
    let rtk_sdk::TypedDecision::HumanApproval(alone) = rtk_sdk::proposal_decision(&held).unwrap()
    else {
        panic!("typed approval")
    };
    let key = rtk_crypto::KeyStore::signing_key(&*w.robot.keystore, rtk_sdk::DEVICE_KEY);
    let alone = rtk_proto::Signed::sign(alone.approval, &key.unwrap().unwrap()).unwrap();
    let mut compose = Compose::new(w.space, w.thread, Payload::Approval(alone));
    compose.audience = only(&[&w.alice, &w.bob]);
    let sent = agent.send(compose).await.unwrap();
    let sent = w.r.wait_accepted(sent, WAIT).await.unwrap();
    w.through(sent).await;
    w.bob.endpoint.sync_member_identities(&w.b).await.unwrap();
    let refused = w.runs(id(9), &w.system).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert_eq!(w.fake.counts().performed, 1);
    w.close().await;
}
