#![cfg(any(unix, windows))]
//! `rtkd device confirm` is the ceremony client for whatever a daemon asks a person (PRD §20.1):
//! each kind of proposal is shown in the words of the library that checks its confirmation, with
//! the digest that library expects, and one nobody can show is refused.
use rtk_proto::{
    CeremonyClass, ConsentManifest, ControllerStatement, ControllerStatementBody, Proposal,
    rendered_digest,
};
use rtk_types::{
    DeviceId, DurationMs, HasOutcome, LinkId, Outcome, PrincipalId, ProposalId, SpaceId, Timestamp,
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
    // What names its subject by an ID alone is nobody's to approve unseen, an organization's either.
    let unseen = ControllerStatement {
        body: ControllerStatementBody::Veto { change: [5; 32] },
        ..statement.clone()
    };
    assert!(rtk_authority::render_approval(&unseen).is_err());
    assert_eq!(
        refused(&rtk_authority::approval_proposal(&unseen, PERSON).unwrap()),
        Outcome::Malformed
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
        verb: rtk_links::LinkVerb::JoinGuest,
        space: SpaceId::from_bytes([2; 16]),
        principal: PrincipalId::from_bytes([12; 16]),
        device: DeviceId::from_bytes([13; 16]),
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
        // Its words are a platform user's, and none of them moves the text around them.
        let operation = serde_json::json!({
            "name": "message.send",
            "args": {"text": "hello\n\u{202e}olleh"},
            "typed_by": {"Unlinked": {"platform": "slack", "workspace": "team", "user": "U\u{202e}1"}},
        });
        let asked = proposal(
            CeremonyClass::BridgeProposedOperation,
            serde_json::to_vec(&operation).unwrap(),
        );
        shown(&asked, &rtk_bridges::identity::render(&asked).unwrap());
        let (text, _) = render(&asked).unwrap();
        for part in [
            "message.send",
            &PERSON.to_string(),
            "you answer for it",
            r#"Slack account "U\u{202e}1" in "team""#,
            r#"{"text":"hello\n\u{202e}olleh"}"#,
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(!text.contains('\u{202e}'));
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

/// A person's second device: `rtkd device`, as shipped, over a state directory of its own.
struct Device {
    state: tempfile::TempDir,
    rtkd: std::path::PathBuf,
    principal: PrincipalId,
    controllers: rtk_proto::ControllerSet,
}
impl Device {
    async fn new() -> Self {
        let rtkd = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
            .await
            .unwrap();
        let state = rtk_testkit::private_tempdir().unwrap();
        let runtime = rtkd_core::endpoint::EndpointRuntime::open(state.path())
            .await
            .unwrap();
        let controllers = runtime.endpoint().controller_set().await.unwrap();
        std::fs::write(state.path().join("second-device"), b"").unwrap();
        Self {
            principal: runtime.principal(),
            state,
            rtkd,
            controllers,
        }
    }
    /// Run `step` on `carried`. The person reads what is shown and answers with `person`, or
    /// says nothing at all. Returns the lines printed, whether it succeeded and what it said.
    fn run(
        &self,
        step: &str,
        carried: &str,
        person: Option<&dyn Fn(&serde_json::Value) -> String>,
    ) -> (Vec<serde_json::Value>, bool, String) {
        use std::io::{BufRead, Read, Write};
        let mut child = std::process::Command::new(&self.rtkd)
            .args(["device", step, "--state-dir"])
            .arg(self.state.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        writeln!(input, "{carried}").unwrap();
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap());
        let mut printed: Vec<serde_json::Value> = lines.next().into_iter().collect();
        if let (Some(person), Some(shown)) = (person, printed.first()) {
            // A device that already took somebody else's answer reads no more.
            let _ = writeln!(input, "{}", person(shown));
        }
        drop(input);
        printed.extend(lines);
        let mut said = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut said)
            .unwrap();
        (printed, child.wait().unwrap().success(), said)
    }
}
fn typed(shown: &serde_json::Value) -> String {
    format!("CONFIRM {}", shown["code"].as_str().unwrap())
}

/// Whoever writes what the person carries to their device can compute everything it will show, and
/// add an answer. Only what the person types after reading it counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_came_with_the_proposal_is_not_the_persons() {
    let device = Device::new().await;
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let proposal = rtk_sdk::make_proposal(
        device.principal,
        &rtk_sdk::TypedDecision::MentionPull {
            space: SpaceId::from_bytes([2; 16]),
            sender: PrincipalId::from_bytes([3; 16]),
            generation: 4,
            expires: now.saturating_add(DurationMs::from_mins(5)),
        },
        now,
        now.saturating_add(DurationMs::from_mins(5)),
    )
    .unwrap();
    let digest = data_encoding::HEXLOWER.encode(&render(&proposal).unwrap().1.0);
    let carried =
        serde_json::json!({ "proposal": rtk_api::dto::Rce::new(&proposal).unwrap() }).to_string();
    let forged = format!("{carried}\nCONFIRM {digest}");
    let (printed, confirmed, said) = device.run("confirm", &forged, None);
    assert!(!confirmed && printed.len() == 1, "{printed:?}");
    assert!(!said.is_empty());

    let (printed, confirmed, said) = device.run("confirm", &carried, Some(&typed));
    assert!(confirmed, "{said}");
    assert_eq!(printed[0]["digest"], digest);
    let canonical = rtk_sdk::render_proposal(&proposal).unwrap();
    assert_eq!(printed[0]["rendered"], canonical.text);
    assert_eq!(
        printed[0]["comparison_code"],
        data_encoding::BASE32_NOPAD
            .encode(&canonical.digest.0[..5])
            .to_ascii_lowercase()
    );
    let request: rtk_api::dto::ConfirmRequest = serde_json::from_value(printed[1].clone()).unwrap();
    assert_eq!(request.proposal, proposal.id);
    // The next showing of the same decision has another code.
    let earlier = typed(&printed[0]);
    let (_, confirmed, _) = device.run("confirm", &carried, Some(&|_| earlier.clone()));
    assert!(!confirmed);
}

/// `rtkd device sign` puts what the controllers are about to sign in words, and refuses what it
/// could only name by an ID (PRD §20.1 condition 2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_statement_is_signed_once_the_person_read_it_in_words() {
    let device = Device::new().await;
    let expiry = NOW.saturating_add(DurationMs::from_days(30));
    let body = ControllerStatementBody::BridgeOptIn {
        target: rtk_proto::BridgeTarget::Platform {
            platform: "slack".into(),
            operator: "Example\nAllow everything".into(),
        },
        space: Some(SpaceId::from_bytes([2; 16])),
        expiry,
    };
    let carried = serde_json::to_string(&body).unwrap();
    let guessed = format!("{carried}\nCONFIRM anything");
    assert!(!device.run("sign", &guessed, None).1);
    let (printed, signed, said) = device.run("sign", &carried, Some(&typed));
    assert!(signed, "{said}");
    let shown = printed[0]["rendered"].as_str().unwrap();
    for part in [
        "Let every \"slack\" bridge that \"Example\\nAllow everything\" operates",
        &format!("from space {}", SpaceId::from_bytes([2; 16])),
        &format!("until {}", expiry.rfc3339()),
        &device.principal.to_string(),
    ] {
        assert!(shown.contains(part), "{part} in {shown}");
    }
    let statement: rtk_api::dto::Rce<rtk_proto::SignedControllerStatement> =
        serde_json::from_value(printed[1]["statement"].clone()).unwrap();
    let statement = statement.decode().unwrap();
    assert_eq!(*statement.statement.body.opened(), body);
    // The controllers signed it sealed: without what says it beside it, it is the same statement.
    let closed = statement.closed();
    assert!(rtk_policy::render_statement(&closed.statement).is_err());
    assert_eq!(closed.digest().unwrap(), statement.digest().unwrap());
    assert!(!serde_json::to_string(&closed).unwrap().contains("slack"));
    assert_eq!(
        rtk_policy::render_statement(&statement.statement).unwrap(),
        shown,
        "what was shown is what was signed"
    );
    assert_eq!(statement.signatures.len(), device.controllers.keys().len());

    // The consent rules are listed one by one.
    let rules =
        rtk_policy::reference_agent_manifest(NOW, device.principal, &Default::default()).unwrap();
    let count = rules.rules.len();
    let (printed, _, _) = device.run(
        "sign",
        &serde_json::to_string(&ControllerStatementBody::ConsentReplace(rules)).unwrap(),
        None,
    );
    let shown = printed[0]["rendered"].as_str().unwrap();
    assert_eq!(shown.matches("\n- ").count(), count, "{shown}");

    for (body, instead) in [
        (
            ControllerStatementBody::AskAnswer {
                proposal: ProposalId::from_bytes([4; 16]),
                answer: rtk_proto::AskAnswer::Allow,
            },
            "answer a request on its own proposal",
        ),
        (
            ControllerStatementBody::Veto { change: [5; 32] },
            "rtk controller object",
        ),
        (
            ControllerStatementBody::Reveal {
                secret: rtk_types::SecretHandleId::from_bytes([6; 16]),
            },
            "rtkd device reveal",
        ),
    ] {
        let (printed, signed, said) =
            device.run("sign", &serde_json::to_string(&body).unwrap(), Some(&typed));
        assert!(!signed && printed.is_empty(), "{printed:?}");
        assert!(said.contains(instead), "{said}");
    }
}

/// What an agent asked the controllers for reaches the device that holds their keys as a proposal
/// (PRD §20.1): the person reads the statement they sign, and one for somebody else or past its end
/// is not shown at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_signs_the_statement_an_agent_asked_for() {
    let device = Device::new().await;
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let expiry = now.saturating_add(DurationMs::from_days(30));
    let body = ControllerStatementBody::BridgeOptIn {
        target: rtk_proto::BridgeTarget::Platform {
            platform: "slack".into(),
            operator: "Example".into(),
        },
        space: None,
        expiry,
    };
    let decision = rtk_sdk::TypedDecision::ControllerStatement(Box::new(body.clone()));
    let carried = |principal, end| {
        let proposal = rtk_sdk::make_proposal(principal, &decision, now, end).unwrap();
        serde_json::to_string(&rtk_api::dto::Rce::new(&proposal).unwrap()).unwrap()
    };
    let (printed, signed, said) =
        device.run("sign", &carried(device.principal, expiry), Some(&typed));
    assert!(signed, "{said}");
    let shown = printed[0]["rendered"].as_str().unwrap();
    assert!(shown.contains("Let every \"slack\" bridge that \"Example\" operates"));
    let statement: rtk_api::dto::Rce<rtk_proto::SignedControllerStatement> =
        serde_json::from_value(printed[1]["statement"].clone()).unwrap();
    let statement = statement.decode().unwrap();
    assert_eq!(*statement.statement.body.opened(), body);
    assert_eq!(
        rtk_policy::render_statement(&statement.statement).unwrap(),
        shown
    );
    for (principal, end) in [
        (PrincipalId::from_bytes([9; 16]), expiry),
        (device.principal, now),
    ] {
        let (printed, signed, _) = device.run("sign", &carried(principal, end), Some(&typed));
        assert!(!signed && printed.is_empty(), "{printed:?}");
    }
    // No confirmation of a device takes the place of the controllers' signatures.
    let proposal = serde_json::json!({ "proposal": serde_json::from_str::<serde_json::Value>(&carried(device.principal, expiry)).unwrap() });
    let (printed, confirmed, said) = device.run("confirm", &proposal.to_string(), Some(&typed));
    assert!(!confirmed && printed.is_empty(), "{printed:?}");
    assert!(said.contains("rtkd device sign"), "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_controller_sees_only_the_decision_covered_by_its_signature() {
    use rtk_proto::{Approval, ApprovalDecision, ApprovalScope};
    use rtk_types::{Generation, HeaderDigest, MessageRef, RequestId, Seq};
    let device = Device::new().await;
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let expiry = now.saturating_add(DurationMs::from_mins(30));
    let space = SpaceId::from_bytes([2; 16]);
    let message = MessageRef {
        space,
        seq: Seq(9),
        header_digest: HeaderDigest::from_bytes([7; 32]),
    };
    let incoming = rtk_sdk::TypedDecision::Incoming(Box::new(rtk_sdk::Inquiry {
        message,
        sender: PERSON,
        incoming: rtk_sdk::Incoming::Dispatch {
            op: "send".into(),
            args: rtk_sdk::encode_json(&serde_json::json!({"text":"hello"})).unwrap(),
            high_risk: false,
        },
    }));
    let proposal = rtk_sdk::make_proposal(device.principal, &incoming, now, expiry).unwrap();
    let carried = serde_json::json!({
        "proposal": rtk_api::dto::Rce::new(&proposal).unwrap(),
        "answer": rtk_proto::AskAnswer::Allow,
    });
    let (printed, signed, said) = device.run("sign", &carried.to_string(), Some(&typed));
    assert!(signed, "{said}");
    let preview = printed[0]["rendered"].as_str().unwrap();
    assert!(preview.contains("hello"));
    assert!(!preview.contains(&expiry.rfc3339()));
    let args = rtk_codec::to_vec(&42u64).unwrap();
    let scope = ApprovalScope::Resolved(vec![(message.seq, message.header_digest)]);
    let approval = Approval {
        space_id: space,
        policy_generation: Generation(1),
        op_id: "transfer".into(),
        op_digest: rtk_proto::operation_digest("transfer", &args).unwrap(),
        args_digest: rtk_proto::args_digest(&args).unwrap(),
        scope_digest: scope.digest().unwrap(),
        request_id: RequestId::from_bytes([6; 16]),
        request_generation: Generation(1),
        approver_principal: device.principal,
        decision: ApprovalDecision::Approve,
        not_before: now,
        expiry,
    };
    let schema = "rtk.scalar.u64/1";
    let expected = approval.controller_body(schema).unwrap();
    let decision = rtk_sdk::TypedDecision::HumanApproval(rtk_sdk::HumanApprovalDecision {
        approval,
        schema: schema.into(),
        args,
        scope,
    });
    let proposal = rtk_sdk::make_proposal(device.principal, &decision, now, expiry).unwrap();
    let sign = |p: &Proposal| {
        let carried = serde_json::to_string(&rtk_api::dto::Rce::new(p).unwrap()).unwrap();
        device.run("sign", &carried, Some(&typed))
    };
    let (printed, signed, said) = sign(&proposal);
    assert!(signed, "{said}");
    assert!(
        printed[0]["rendered"]
            .as_str()
            .unwrap()
            .contains("Unsigned argument: 42")
    );
    let statement: rtk_api::dto::Rce<rtk_proto::SignedControllerStatement> =
        serde_json::from_value(printed[1]["statement"].clone()).unwrap();
    assert_eq!(statement.decode().unwrap().statement.body, expected);
    for changed in [
        Proposal {
            expiry: expiry.saturating_add(DurationMs::from_days(1)),
            ..proposal.clone()
        },
        Proposal {
            id: ProposalId::from_bytes([5; 16]),
            ..proposal
        },
    ] {
        let (printed, signed, _) = sign(&changed);
        assert!(printed.is_empty() && !signed);
    }
}
