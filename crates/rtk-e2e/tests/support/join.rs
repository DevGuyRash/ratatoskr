//! PRD §6.15, §13.9. Admission through two provisioned daemons.
use super::until;
use crate::support::{Daemon, completed};
use rtk_api::{dto::*, ops};
use rtk_types::{CapabilityId, Confidentiality, Discoverability, Outcome, RequestId, SpaceId};

pub async fn space(
    alice: &Daemon,
    confidentiality: Confidentiality,
    required_capabilities: Vec<CapabilityId>,
) -> SpaceId {
    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    // A host-confidential space takes a request only once both sides compared a code.
    policy.min_label = rtk_types::ConfidentialityLabel::Sealed;
    policy.set_axes(confidentiality, Discoverability::Unlisted);
    let space = SpaceCreateRequest {
        external_rejoin: false,
        name: "team".into(),
        template: "template.community".parse().unwrap(),
        confidentiality,
        discoverability: Discoverability::Unlisted,
        required_capabilities,
        required_proven: Vec::new(),
        keep_little: false,
        default_burn: None,
        retention: None,
        policy: Some(policy),
        profile: CryptoProfile::Standard,
        history_policy: HistoryPolicy::None,
        archive_custodians: vec![],
        witnesses: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    completed(alice.call::<ops::SpaceCreate>(&space).await).space
}

pub async fn admit(alice: &Daemon, who: &Daemon, space: SpaceId) {
    let ask = JoinRequest {
        space: Some(space),
        link: None,
        note: "it is me".into(),
        accept_disclosure: false,
        introduction: None,
    };
    // The space takes requests once Alice's daemon has published the key they are sealed to.
    let request = std::cell::Cell::new(None);
    let last = std::cell::RefCell::new(None);
    until("the space takes requests to join", || async {
        match who.call::<ops::Join>(&ask).await.reply {
            Reply::Completed { result } => {
                request.set(Some(result.request));
                true
            }
            Reply::Reported {
                outcome, reason, ..
            } => {
                let mut last = last.borrow_mut();
                if last.as_ref() != Some(&outcome) {
                    eprintln!("join request waiting in {space}: {outcome:?} {reason:?}");
                    *last = Some(outcome);
                }
                false
            }
        }
    })
    .await;
    let request: RequestId = request.get().unwrap();
    let approval = JoinDecisionRequest {
        space: None,
        request,
        approve: true,
        proposal: None,
    };
    until("Alice's daemon has the request", || async {
        let reply = alice.call::<ops::JoinApprove>(&approval).await.reply;
        matches!(
            reply,
            Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
        )
    })
    .await;
    let asked = RequestRef { space, request };
    until("the newcomer is admitted", || async {
        let progress = completed(who.call::<ops::RequestGet>(&asked).await);
        assert_eq!(progress.status.outcome, None, "{progress:?}");
        progress.status.accepted
    })
    .await;
}
