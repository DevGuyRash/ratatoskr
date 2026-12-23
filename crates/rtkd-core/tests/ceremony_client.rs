#![cfg(any(unix, windows))]
//! `rtkd device confirm` is the ceremony client for whatever a daemon asks a person (PRD §20.1):
//! each kind of proposal is shown in the words of the library that checks its confirmation, with
//! the digest that library expects, and one nobody can show is refused.
use rtk_proto::{
    CeremonyClass, ConsentManifest, ControllerStatement, ControllerStatementBody, Proposal,
    rendered_digest,
};
use rtk_types::{
    DurationMs, HasOutcome, LinkId, Outcome, PrincipalId, ProposalId, SpaceId, Timestamp,
};
use rtkd_core::secret_confirmation::render;

const PERSON: PrincipalId = PrincipalId::from_bytes([1; 16]);
const NOW: Timestamp = Timestamp::from_millis(1_800_000_000_000);

fn proposal(class: CeremonyClass, decision: Vec<u8>) -> Proposal {
    Proposal {
        id: ProposalId::from_bytes([9; 16]),
        class,
        principal: PERSON,
        decision,
        created_at: NOW,
        expiry: NOW.saturating_add(DurationMs::from_mins(5)),
    }
}
fn shown(proposal: &Proposal, expected: &str) {
    let (text, digest) = render(proposal).unwrap();
    assert_eq!(text, expected);
    assert_eq!(digest, rendered_digest(proposal, expected).unwrap());
}
fn refused(proposal: &Proposal) -> Outcome {
    render(proposal).unwrap_err().outcome()
}

#[test]
fn every_kind_of_decision_is_shown_in_the_words_its_owner_checks() {
    // The endpoint's own typed decisions.
    let decision = rtk_sdk::TypedDecision::MentionPull {
        space: SpaceId::from_bytes([2; 16]),
        sender: PrincipalId::from_bytes([3; 16]),
        generation: 4,
        expires: NOW,
    };
    let typed = rtk_sdk::make_proposal(
        PERSON,
        &decision,
        NOW,
        NOW.saturating_add(DurationMs::from_mins(5)),
    )
    .unwrap();
    shown(&typed, &rtk_sdk::render_proposal(&typed).unwrap().text);
    // The same decision under another class is nobody's.
    let mut other = typed;
    other.class = CeremonyClass::AirlockAsk;
    assert_eq!(refused(&other), Outcome::Malformed);

    // An organization's review of a manifest and its approval of a controller statement.
    let manifest = rtk_policy::reference_agent_manifest(NOW, PERSON, &Default::default()).unwrap();
    let review = rtk_authority::ReviewedManifest {
        org: rtk_types::OrgId::from_bytes([5; 16]),
        manifest: manifest.clone(),
        author: PrincipalId::from_bytes([6; 16]),
        reviewer: PERSON,
        reviewed_at: NOW,
        permitted_bodies: vec![ControllerStatementBody::ConsentLoosen(manifest.clone())],
        approvers: vec![PERSON],
    };
    shown(&review.proposal().unwrap(), &review.render().unwrap());
    let statement = ControllerStatement {
        principal: PrincipalId::from_bytes([7; 16]),
        body: ControllerStatementBody::ConsentReplace(ConsentManifest { ..manifest }),
        signed_at: NOW,
    };
    let mut approval = rtk_authority::approval_proposal(&statement, PERSON).unwrap();
    shown(
        &approval,
        &rtk_authority::render_approval(&statement).unwrap(),
    );
    approval.id = ProposalId::from_bytes([8; 16]);
    assert_eq!(
        refused(&approval),
        Outcome::Malformed,
        "the ID is the statement's"
    );

    // Someone who redeems a link that a person must approve.
    let context = rtk_links::admission::AdmissionContext::Ticket {
        link: LinkId::from_bytes([10; 16]),
        space: SpaceId::from_bytes([2; 16]),
        key: [11; 32],
        key_package: None,
    };
    for class in [
        CeremonyClass::ApproveOnRedeem,
        CeremonyClass::HostConfidentialJoin,
    ] {
        shown(
            &proposal(class, rtk_codec::to_vec(&context).unwrap()),
            &rtk_links::admission::render_ceremony(&context).unwrap(),
        );
    }

    // What a bridge asks on a platform user's behalf.
    #[cfg(feature = "notify")]
    {
        let operation = rtk_bridges::identity::Operation {
            name: "message.send".into(),
            args: serde_json::json!({"text": "hello"}),
        };
        let asked = proposal(
            CeremonyClass::BridgeProposedOperation,
            serde_json::to_vec(&operation).unwrap(),
        );
        shown(&asked, &rtk_bridges::identity::render(&asked).unwrap());
        let account = rtk_bridges::identity::Account {
            platform: rtk_bridges::Platform::Slack,
            workspace: "team".into(),
            user: "U1".into(),
        };
        let asked = proposal(
            CeremonyClass::PlatformAccountLink,
            rtk_codec::to_vec(&account).unwrap(),
        );
        shown(&asked, &rtk_bridges::identity::render(&asked).unwrap());
    }

    // A reveal is bound to a key made for it, which this step has none of.
    let reveal = render(&proposal(CeremonyClass::SecretReveal, vec![0])).unwrap_err();
    assert!(
        reveal.to_string().contains("rtkd device reveal"),
        "{reveal}"
    );
    assert_eq!(
        refused(&proposal(CeremonyClass::ControllerVeto, vec![0])),
        Outcome::Malformed
    );
}
