//! The reviewed consent of an agent (PRD §12.9, §25 F3): allowances last 30 days, renew without a
//! person for 90 days after a controller's review, never give back what the device narrowed, and
//! can be reviewed again after all of them lapsed.
mod common;

use common::{Member, Pki};
use rtk_crypto::{KeyClass, SigningKey};
use rtk_env::ManualClock;
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    ControllerStatement, ControllerStatementBody, PrincipalKind, SignedControllerStatement,
};
use rtk_sdk::{JoinDecision, SpaceKind};
use rtk_types::{DurationMs, HasOutcome, Outcome, Timestamp};
use std::sync::Arc;

struct Agent {
    pki: Pki,
    clock: ManualClock,
    member: Member,
    controller: SigningKey,
}

impl Agent {
    /// An agent as its daemon finds it after enrollment, with its operator's lists.
    async fn undecided() -> Self {
        let clock = ManualClock::new(Timestamp::from_millis(1_900_000_000_000));
        let pki = Pki::new(Arc::new(clock.clone()));
        let held = rtk_types::KeyCustody::PrincipalHeld;
        let feeds = pki.feeds(1);
        let member =
            Member::enroll_undecided(&pki, 7, PrincipalKind::Agent, feeds, held, false).await;
        let own = |role: &str| (pki.org, role.to_owned());
        let lists = rtk_policy::AgentConsentPolicy {
            own_org: Some(pki.org),
            allowed_org_roles: [own("human"), own("agent")].into(),
            ..Default::default()
        };
        member.endpoint.set_agent_policy(lists).await.unwrap();
        let controller = common::controller_key(member.principal);
        Self {
            pki,
            clock,
            member,
            controller,
        }
    }

    async fn new() -> Self {
        let clock = ManualClock::new(Timestamp::from_millis(1_900_000_000_000));
        let pki = Pki::new(Arc::new(clock.clone()));
        let member = Member::enroll(&pki, 7, PrincipalKind::Agent).await;
        let controller = common::controller_key(member.principal);
        Self {
            pki,
            clock,
            member,
            controller,
        }
    }

    fn days(&self, days: u64) {
        self.clock.advance(DurationMs::from_days(days));
    }

    fn signed(&self, manifest: ConsentManifest, key: &SigningKey) -> SignedControllerStatement {
        SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: self.member.principal,
                signed_at: self.member.endpoint.now(),
                body: ControllerStatementBody::ConsentReplace(manifest),
            },
            &[key],
        )
        .unwrap()
    }

    async fn review(&self) {
        let endpoint = &self.member.endpoint;
        let shown = endpoint.consent_under_review().await.unwrap();
        let next = endpoint
            .consent_approved_again(shown.manifest)
            .await
            .unwrap();
        endpoint
            .approve_consent_again(self.signed(next, &self.controller))
            .await
            .unwrap();
    }

    /// What the daemon does in every maintenance round. Whether anything was due.
    async fn renew(&self) -> bool {
        let endpoint = &self.member.endpoint;
        let Some(next) = endpoint.consent_to_issue().await.unwrap() else {
            return false;
        };
        endpoint
            .issue_consent(self.signed(next, &self.controller))
            .await
            .unwrap();
        true
    }

    async fn manifest(&self) -> ConsentManifest {
        self.member
            .endpoint
            .consent_under_review()
            .await
            .unwrap()
            .manifest
    }

    /// The days until the contact allowance ends; none once it has.
    async fn contact_days_left(&self) -> Option<u64> {
        let now = self.member.endpoint.now();
        let manifest = self.manifest().await;
        let end = rule(&manifest, ConsentAction::Contact).expiry().unwrap();
        (end >= now)
            .then(|| end.saturating_since(now).as_millis() / DurationMs::from_days(1).as_millis())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_signed_expiry_reaches_another_device_of_the_agent() {
    let mut agent = Agent::new().await;
    let phone = agent.member.link_device(&agent.pki, 8).await;
    common::introduce(&agent.member, &phone).await;
    let broker = agent.pki.sqlite_broker();
    let desk = common::consent::online(&broker, &agent.member).await;
    let mobile = common::consent::online(&broker, &phone).await;
    common::consent::note_to_self(&agent.pki, &agent.member, &desk, &phone).await;
    let before = agent.manifest().await;
    agent.review().await;
    let reviewed = agent.manifest().await;
    assert!(reviewed.version > before.version);
    common::eventually(&phone.endpoint, || async {
        common::consent::manifest(&phone).await == reviewed
    })
    .await;
    desk.close().await;
    mobile.close().await;
}

fn rule(manifest: &ConsentManifest, action: ConsentAction) -> &ConsentRule {
    let mut rules = manifest.rules.iter();
    rules.find(|rule| rule.action() == action).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn allowances_renew_for_ninety_days_after_a_review_and_a_lapsed_version_is_reviewed_again() {
    let agent = Agent::new().await;
    // No controller signed the version in force, so nothing issues it again.
    agent.days(25);
    assert!(!agent.renew().await);

    agent.review().await;
    assert_eq!(agent.contact_days_left().await, Some(30));
    assert!(!agent.renew().await, "nothing ends soon");
    for _ in 0..4 {
        agent.days(21);
        assert!(agent.renew().await);
        assert_eq!(agent.contact_days_left().await, Some(30));
    }

    // Day 105: the review is over. What was issued last still runs out, and nothing follows it.
    agent.days(21);
    assert!(!agent.renew().await);
    assert_eq!(agent.contact_days_left().await, Some(9));
    agent.days(10);
    assert_eq!(agent.contact_days_left().await, None);
    assert!(!agent.renew().await);

    agent.review().await;
    assert_eq!(agent.contact_days_left().await, Some(30));
    agent.days(21);
    assert!(agent.renew().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_never_gives_back_what_the_device_narrowed() {
    let agent = Agent::new().await;
    agent.review().await;
    let endpoint = &agent.member.endpoint;
    let held = agent.manifest().await;
    let soon = endpoint.now().saturating_add(DurationMs::from_days(22));
    let mut narrowed = held.clone();
    narrowed.base_version = Some(held.version);
    narrowed.version += 1;
    for old in &mut narrowed.rules {
        if old.action() == ConsentAction::Contact {
            *old = allow(old.subject().clone(), ConsentAction::Contact, soon);
        }
    }
    endpoint.narrow_consent(narrowed).await.unwrap();

    agent.days(21);
    assert!(agent.renew().await, "the untouched allowances are due");
    let manifest = agent.manifest().await;
    assert_eq!(
        rule(&manifest, ConsentAction::Contact).expiry(),
        Some(soon),
        "the narrowed one keeps the end the device gave it"
    );
    assert!(rule(&manifest, ConsentAction::Admission).expiry() > Some(soon));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_controller_issues_a_version_and_only_the_reviewed_rules() {
    let agent = Agent::new().await;
    agent.review().await;
    agent.days(21);
    let endpoint = &agent.member.endpoint;
    let due = endpoint.consent_to_issue().await.unwrap().unwrap();

    let mut rng = rtk_crypto::SeededRng::from_u64(99);
    let stranger = SigningKey::generate(&mut rng, KeyClass::Controller);
    let refused = endpoint.issue_consent(agent.signed(due.clone(), &stranger));
    assert_eq!(refused.await.unwrap_err().outcome(), Outcome::PolicyDenied);

    // A renewal and a review change nothing but the ends: a new rule, or an end past the bound
    // every allowance has, is a loosening with its own path.
    let end = endpoint.now().saturating_add(DurationMs::from_days(1));
    let mut wider = due.clone();
    wider.rules.push(allow(
        ConsentSubject::Anyone,
        ConsentAction::Observation,
        end,
    ));
    let mut longer = due.clone();
    for old in &mut longer.rules {
        let end = endpoint.now().saturating_add(DurationMs::from_days(31));
        if old.action() == ConsentAction::Contact {
            *old = allow(old.subject().clone(), ConsentAction::Contact, end);
        }
    }
    for version in [wider, longer] {
        let signed = agent.signed(version, &agent.controller);
        let issued = endpoint.issue_consent(signed.clone()).await;
        assert_eq!(issued.unwrap_err().outcome(), Outcome::PolicyDenied);
        let approved = endpoint.approve_consent_again(signed).await;
        assert_eq!(approved.unwrap_err().outcome(), Outcome::PolicyDenied);
    }
    endpoint
        .issue_consent(agent.signed(due, &agent.controller))
        .await
        .unwrap();
}

/// A review of ordinary contact rules never accepts a stranger's introduction.
#[tokio::test(flavor = "multi_thread")]
async fn introductions_wait_even_after_a_controller_approved_the_reference() {
    let agent = Agent::undecided().await;
    let stranger = Member::enroll(&agent.pki, 43, PrincipalKind::Agent).await;
    common::introduce(&stranger, &agent.member).await;
    let endpoint = &agent.member.endpoint;
    endpoint.install_reference_consent().await.unwrap();
    let introduce = || {
        let peer = agent.member.principal;
        let direct = SpaceKind::Direct { peer };
        decision(
            &agent.pki,
            &stranger,
            &agent.member,
            SpaceTemplate::Direct,
            direct,
        )
    };
    let held = introduce().await;
    assert!(matches!(held, JoinDecision::Held { .. }), "{held:?}");
    assert_eq!(endpoint.airlock().await.unwrap().len(), 1);

    agent.review().await;
    assert_eq!(endpoint.airlock().await.unwrap().len(), 1);
    let next = introduce().await;
    assert!(matches!(next, JoinDecision::Held { .. }), "{next:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_controller_can_accept_one_named_introducer_in_advance() {
    let agent = Agent::undecided().await;
    let endpoint = &agent.member.endpoint;
    let mut manifest = endpoint.consent_to_issue().await.unwrap().unwrap();
    let named = Member::enroll(&agent.pki, 45, PrincipalKind::Agent).await;
    let other = Member::enroll(&agent.pki, 46, PrincipalKind::Agent).await;
    manifest.rules.push(allow(
        ConsentSubject::DirectIntroduction {
            org: agent.pki.org,
            principal: Some(named.principal),
        },
        ConsentAction::Contact,
        endpoint.now().saturating_add(DurationMs::from_days(10)),
    ));
    endpoint
        .issue_consent(agent.signed(manifest, &agent.controller))
        .await
        .unwrap();
    for from in [&named, &other] {
        common::introduce(from, &agent.member).await;
        let direct = SpaceKind::Direct {
            peer: agent.member.principal,
        };
        let answer = decision(
            &agent.pki,
            from,
            &agent.member,
            SpaceTemplate::Direct,
            direct,
        )
        .await;
        assert_eq!(
            matches!(answer, JoinDecision::Offer(_)),
            from.principal == named.principal
        );
    }
    assert_eq!(endpoint.airlock().await.unwrap().len(), 1);
}

/// §12.9: blocking somebody never depends on what waits in the airlock. An invitation that the
/// database returns damaged stays there, and the block is in force.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_invitation_does_not_keep_anybody_from_blocking() {
    let agent = Agent::undecided().await;
    let stranger = Member::enroll(&agent.pki, 44, PrincipalKind::Agent).await;
    common::introduce(&stranger, &agent.member).await;
    let endpoint = &agent.member.endpoint;
    endpoint.install_reference_consent().await.unwrap();
    let peer = agent.member.principal;
    let direct = SpaceKind::Direct { peer };
    let held = decision(
        &agent.pki,
        &stranger,
        &agent.member,
        SpaceTemplate::Direct,
        direct,
    )
    .await;
    assert!(matches!(held, JoinDecision::Held { .. }), "{held:?}");
    let database = rusqlite::Connection::open(&agent.member.db).unwrap();
    let damaged = database
        .execute(
            "UPDATE sdk_records SET value=X'ff' WHERE kind='airlock'",
            [],
        )
        .unwrap();
    assert_eq!(damaged, 1);

    let held = endpoint.consent_manifest(peer).await.unwrap().unwrap();
    let mut next = held.statement;
    next.base_version = Some(next.version);
    next.version += 1;
    let deny = ConsentRule::new(
        ConsentSubject::Principal(stranger.principal),
        ConsentAction::Contact,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap();
    next.rules.push(deny.clone());
    endpoint.narrow_consent(next).await.unwrap();
    let held = endpoint.consent_manifest(peer).await.unwrap().unwrap();
    assert!(held.statement.rules.contains(&deny));
}

/// §12.9: a person is asked about every contact and admission, and a service declines contact and
/// asks about admission. The agents' reference manifest accepts both from the whole own org, so
/// neither the round every daemon runs nor a controller's signature puts it in force for them.
#[tokio::test(flavor = "multi_thread")]
async fn only_an_agent_takes_the_reference_manifest() {
    let pki = common::system_pki();
    let stranger = Member::enroll(&pki, 40, PrincipalKind::Agent).await;
    for (seed, kind, contact_is_held) in [
        (41, PrincipalKind::Human, true),
        (42, PrincipalKind::Service, false),
    ] {
        let held = rtk_types::KeyCustody::PrincipalHeld;
        let member = Member::enroll_undecided(&pki, seed, kind, pki.feeds(1), held, false).await;
        common::introduce(&stranger, &member).await;
        let endpoint = &member.endpoint;

        // The daemon's round: with a controller key here, and with that key elsewhere.
        let controller = common::controller_key(member.principal);
        let signed = |manifest| {
            SignedControllerStatement::sign_ed25519(
                ControllerStatement {
                    principal: member.principal,
                    signed_at: endpoint.now(),
                    body: ControllerStatementBody::ConsentReplace(manifest),
                },
                &[&controller],
            )
            .unwrap()
        };
        if let Some(due) = endpoint.consent_to_issue().await.unwrap() {
            endpoint.issue_consent(signed(due)).await.unwrap();
        }
        endpoint.install_reference_consent().await.unwrap();
        // Nor does a caller that made the manifest itself get it in.
        let reference = rtk_policy::reference_agent_manifest(
            endpoint.now(),
            member.principal,
            &rtk_policy::AgentConsentPolicy {
                own_org: Some(pki.org),
                ..Default::default()
            },
        )
        .unwrap();
        for refused in [
            endpoint.issue_consent(signed(reference.clone())).await,
            endpoint.approve_consent_again(signed(reference)).await,
        ] {
            assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyDenied);
        }

        // An agent of the same org introduces itself, then invites into a space of several.
        let direct = SpaceKind::Direct {
            peer: member.principal,
        };
        let introduction = decision(&pki, &stranger, &member, SpaceTemplate::Direct, direct).await;
        match introduction {
            JoinDecision::Held { .. } => assert!(contact_is_held, "{kind:?}"),
            JoinDecision::Declined => assert!(!contact_is_held, "{kind:?}"),
            JoinDecision::Offer(_) => panic!("{kind:?} let a stranger in without being asked"),
        }
        let invitation = decision(
            &pki,
            &stranger,
            &member,
            SpaceTemplate::Team,
            SpaceKind::Group,
        )
        .await;
        assert!(
            matches!(invitation, JoinDecision::Held { .. }),
            "{kind:?} was not asked about an invitation: {invitation:?}"
        );
    }
}

async fn decision(
    pki: &Pki,
    from: &Member,
    to: &Member,
    template: SpaceTemplate,
    kind: SpaceKind,
) -> JoinDecision {
    let space = from
        .endpoint
        .create_space(pki.template(template), kind)
        .await
        .unwrap();
    let invitation = from.endpoint.invite(space, to.principal).await.unwrap();
    to.endpoint.consider_invitation(invitation).await.unwrap()
}

fn allow(subject: ConsentSubject, action: ConsentAction, end: Timestamp) -> ConsentRule {
    ConsentRule::new(
        subject,
        action,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        Some(end),
        false,
        None,
        None,
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn org_reissue_needs_both_signatures_and_keeps_the_original_review_date() {
    let agent = Agent::new().await;
    let endpoint = &agent.member.endpoint;
    let reviewed_at = endpoint.now();
    agent.days(21);
    let request = endpoint.org_renewal_due().await.unwrap().unwrap().statement;
    let mut renewed = agent.manifest().await;
    renewed.base_version = Some(renewed.version);
    renewed.version += 1;
    renewed.issued_at = endpoint.now();
    for rule in &mut renewed.rules {
        if rule.decision() == ConsentDecision::Allow {
            *rule = rtk_policy::renew_allow_rule(rule, endpoint.now(), reviewed_at).unwrap();
        }
    }
    let mut receipt = rtk_proto::ConsentReissue {
        request,
        reviewed_at,
        signatures: vec![],
    };
    let sign = |value| rtk_proto::Signed::sign(value, &agent.pki.authority).unwrap();
    assert!(
        endpoint
            .accept_org_reissue(sign(receipt.clone()))
            .await
            .is_err()
    );
    receipt.signatures = agent.signed(renewed.clone(), &agent.controller).signatures;
    let mut forged = sign(receipt.clone());
    forged.statement.reviewed_at = endpoint.now();
    assert!(endpoint.accept_org_reissue(forged).await.is_err());
    assert_eq!(agent.contact_days_left().await, Some(9));
    endpoint
        .accept_org_reissue(sign(receipt.clone()))
        .await
        .unwrap();
    assert_eq!(agent.manifest().await, renewed);
    assert_eq!(
        endpoint
            .consent_review()
            .await
            .unwrap()
            .unwrap()
            .reviewed_at,
        reviewed_at
    );
    assert_eq!(
        endpoint
            .accept_org_reissue(sign(receipt))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
}
