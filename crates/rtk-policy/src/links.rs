use crate::authority::Right;
use crate::error::{LinkForbiddenReason, PolicyError};
use crate::operation::OperationRegistry;
use rtk_types::{Confidentiality, LinkLevel, ReachClass, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Link verbs from §13.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinkVerb {
    /// Read an immutable snapshot.
    View,
    /// Deposit to a drop box.
    Post,
    /// Redeem a guest membership ticket.
    JoinGuest,
    /// Redeem an enrollment ticket.
    Enroll,
}

/// How a link is fetched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RetrievalMode {
    /// GET returns the object repeatedly until expiry/revocation.
    Repeatable,
    /// GET is metadata only; POST consumes the object once.
    Once,
}

/// Declared gateway for L3 links.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayDeclaration {
    /// Operator name, if independently declared.
    pub operator: Option<String>,
    /// Infrastructure statement, if independently declared.
    pub infrastructure: Option<String>,
    /// Whether it is independent of the host.
    pub host_independent: bool,
}

impl GatewayDeclaration {
    /// A gateway is independently declared only when all three statements hold.
    pub fn independent(&self) -> bool {
        self.host_independent
            && self.operator.as_ref().is_some_and(|v| !v.trim().is_empty())
            && self
                .infrastructure
                .as_ref()
                .is_some_and(|v| !v.trim().is_empty())
    }
}

/// Inputs to the normative §13.6 link verdict table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRequest {
    /// Link level.
    pub level: LinkLevel,
    /// Verb.
    pub verb: LinkVerb,
    /// Repeatable or once retrieval.
    pub retrieval: RetrievalMode,
    /// Reader reach class.
    pub reader: ReachClass,
    /// Target space confidentiality.
    pub target_confidentiality: Confidentiality,
    /// Whether the target has the stronger host-confidential label.
    pub target_host_confidential: bool,
    /// Whether the target is direct, solo, or bridged-pair locked.
    pub target_locked: bool,
    /// Join links into host-confidential spaces need approve-on-redeem.
    pub approve_on_redeem: bool,
    /// Serving expiry; every link must have one.
    pub expiry: Option<Timestamp>,
    /// Creation time.
    pub now: Timestamp,
    /// Whether the immutable snapshot contains view-once/after-n-reads content.
    pub contains_view_once: bool,
    /// Whether it contains a secret envelope.
    pub contains_secret: bool,
    /// Whether a time-based trigger is present.
    pub earliest_trigger: Option<Timestamp>,
    /// Creator's derivative consent.
    pub author_allows: bool,
    /// Rights this link would carry (the ceiling list must always be empty).
    pub ceiling_rights: BTreeSet<Right>,
    /// A chosen passphrase is outside the identity layer.
    pub passphrase_outside_identity: bool,
    /// A passphrase is the only protection for a host-stored key.
    pub passphrase_only: bool,
    /// A secret appeared in a query string.
    pub secret_in_query: bool,
    /// A credential appeared in a URL path.
    pub credential_in_path: bool,
    /// A secret or ticket was sent through a shortener.
    pub through_shortener: bool,
    /// Fetching would perform an operation.
    pub action_link: bool,
    /// GET consumes state.
    pub consuming_get: bool,
    /// L3 gateway declaration.
    pub gateway: Option<GatewayDeclaration>,
    /// A GET-only reader cannot use once mode.
    pub get_only_reader: bool,
    /// Whether the L2 passphrase was checked by the identity layer.
    pub passphrase_checked_by_server: bool,
    /// Whether a broker would receive plaintext for this link.
    pub plaintext_by_broker: bool,
    /// Whether the serving request is bound to the preferred holder key.
    pub holder_bound: bool,
    /// Creator capability expiry; a link cannot outlive it.
    pub creator_capability_expires: Option<Timestamp>,
    /// Whether a creator principal exists (anonymous pastes are unavailable).
    pub creator_present: bool,
}

impl Default for LinkRequest {
    fn default() -> Self {
        Self {
            level: LinkLevel::L0,
            verb: LinkVerb::View,
            retrieval: RetrievalMode::Repeatable,
            reader: ReachClass::R0,
            target_confidentiality: Confidentiality::Sealed,
            target_locked: false,
            approve_on_redeem: false,
            expiry: None,
            now: Timestamp::UNIX_EPOCH,
            contains_view_once: false,
            contains_secret: false,
            earliest_trigger: None,
            author_allows: false,
            ceiling_rights: BTreeSet::new(),
            passphrase_outside_identity: false,
            passphrase_only: false,
            secret_in_query: false,
            credential_in_path: false,
            through_shortener: false,
            action_link: false,
            consuming_get: false,
            gateway: None,
            get_only_reader: false,
            target_host_confidential: false,
            passphrase_checked_by_server: false,
            plaintext_by_broker: false,
            holder_bound: false,
            creator_capability_expires: None,
            creator_present: true,
        }
    }
}

/// The four normative verdict classes plus the explicit unavailable/not-provided cases.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkVerdict {
    /// Safe on the declared native/local opening path.
    SafeOnOpeningPath,
    /// Works, but the object is a labeled confidentiality downgrade.
    LabeledDowngrade(String),
    /// The combination is forbidden.
    Forbidden(LinkForbiddenReason),
    /// No such mechanism exists (L4/broker plaintext).
    NotProvided,
    /// The reader cannot perform this path (for example once on GET-only).
    NotAvailable,
    /// No host-proof option exists for this reader.
    NotHostProof,
    /// Preferred holder-bound request signature path.
    PreferredHolderBound,
    /// The link cannot outlive its creator capability.
    Impossible,
}

/// A verdict and the serving label it earns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkDecision {
    /// Verdict table result.
    pub verdict: LinkVerdict,
    /// Optional resulting confidentiality label.
    pub label: Option<String>,
}

/// Rights that no link may ever grant.
pub fn link_rights_ceiling(registry: &OperationRegistry) -> BTreeSet<Right> {
    let mut ceiling: BTreeSet<_> = [
        "invite",
        "admit",
        "declassify",
        "spend",
        "project",
        "burn",
        "role:create",
        "role:edit",
        "space:admin",
        "wake:multicast",
        "mention:all",
        "request:root",
        "list",
        "bridge:attach",
        "secret:create",
        "secret:share",
        "call:start",
        "template:apply",
        "webhook:*",
        "link:create:*",
        "role:*",
        "wake:*",
    ]
    .into_iter()
    .map(Right::literal)
    .collect();
    ceiling.extend(
        registry
            .descriptors()
            .filter(|descriptor| descriptor.op_class != rtk_types::OpClass::Inform)
            .flat_map(|descriptor| descriptor.required_rights.iter())
            .filter(|right| right.as_str() != "send")
            .cloned(),
    );
    ceiling
}

/// Whether a candidate right is on the link ceiling list.
pub fn link_grants_allowed(registry: &OperationRegistry, rights: &BTreeSet<Right>) -> bool {
    let ceiling = link_rights_ceiling(registry);
    rights.iter().all(|right| {
        // §13.5 explicitly gives link guests the named-thread send right.
        right.as_str() == "send"
            || (!ceiling
                .iter()
                .any(|denied| denied.covers(right) || right.covers(denied))
                && registry.descriptors().any(|descriptor| {
                    descriptor
                        .required_rights
                        .iter()
                        .any(|required| right.covers(required))
                })
                && !registry.descriptors().any(|descriptor| {
                    descriptor.op_class != rtk_types::OpClass::Inform
                        && descriptor
                            .required_rights
                            .iter()
                            .any(|required| right.covers(required))
                }))
    })
}

/// Whether a gateway's bearer credential may carry `rights`: the ceiling of a link (§17.4), except
/// for `claim`. The R1 contract has a header-only agent claim a request and return its result, so
/// that right is granted to it by name as `send` is, and stays closed to links.
pub fn gateway_bearer_allowed(registry: &OperationRegistry, rights: &BTreeSet<Right>) -> bool {
    let mut others = rights.clone();
    others.retain(|right| right.as_str() != "claim");
    link_grants_allowed(registry, &others)
}

/// Evaluate all cells of §13.6 in a fail-closed order.
pub fn evaluate_link(
    registry: &OperationRegistry,
    request: &LinkRequest,
) -> Result<LinkDecision, PolicyError> {
    if !request.creator_present {
        return Ok(LinkDecision {
            verdict: LinkVerdict::NotProvided,
            label: None,
        });
    }
    if request.expiry.is_none() {
        return Err(PolicyError::LinkForbidden(LinkForbiddenReason::NoExpiry));
    }
    if let Some(expiry) = request.expiry {
        if expiry < request.now
            || request
                .earliest_trigger
                .is_some_and(|trigger| expiry > trigger)
        {
            return Err(PolicyError::PolicyDenied);
        }
        let parameter = match request.level {
            LinkLevel::L0 => rtk_types::Param::LinkL0Lifetime,
            LinkLevel::L1 => rtk_types::Param::LinkL1Lifetime,
            LinkLevel::L2 => rtk_types::Param::LinkL2Lifetime,
            LinkLevel::L3 => rtk_types::Param::LinkL3Lifetime,
        };
        if parameter
            .check(rtk_types::defaults::Value::Duration(
                expiry.saturating_since(request.now),
            ))
            .is_err()
        {
            return Err(PolicyError::BoundViolated(parameter));
        }
        if request
            .creator_capability_expires
            .is_some_and(|creator_expiry| expiry > creator_expiry)
        {
            return Ok(LinkDecision {
                verdict: LinkVerdict::Impossible,
                label: None,
            });
        }
    }
    if !request.ceiling_rights.is_empty() && !link_grants_allowed(registry, &request.ceiling_rights)
    {
        return Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::CeilingRight,
        ));
    }
    if request.contains_view_once {
        return Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::ViewOnceSnapshot,
        ));
    }
    if request.contains_secret {
        return Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::SecretSnapshot,
        ));
    }
    if !request.author_allows {
        return Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::AuthorConsent,
        ));
    }
    if request.passphrase_outside_identity {
        return Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::PassphraseOutsideIdentityLayer,
        ));
    }
    if request.passphrase_only {
        return Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::PassphraseOnly,
        ));
    }
    if request.secret_in_query {
        return Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::SecretInQuery,
        ));
    }
    if request.credential_in_path {
        return Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::CredentialInPath,
        ));
    }
    if request.through_shortener {
        return Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::SecretThroughShortener,
        ));
    }
    if request.action_link {
        return Err(PolicyError::LinkForbidden(LinkForbiddenReason::ActionLink));
    }
    if request.consuming_get {
        return Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::ConsumingGet,
        ));
    }
    if matches!(request.level, LinkLevel::L1 | LinkLevel::L2)
        && matches!(request.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
    {
        if request.target_locked {
            return Err(PolicyError::LinkForbidden(
                LinkForbiddenReason::JoinLockedSpace,
            ));
        }
        if request.target_host_confidential && !request.approve_on_redeem {
            return Err(PolicyError::LinkForbidden(
                LinkForbiddenReason::JoinHostConfidentialWithoutApproval,
            ));
        }
    }

    // §13.5: R2 can decrypt object boxes; membership and enrollment require the native R3 path.
    if matches!(request.level, LinkLevel::L1 | LinkLevel::L2)
        && matches!(request.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
        && request.reader < ReachClass::R3
    {
        return Err(PolicyError::UnsupportedForReachClass);
    }
    // A tool can be more restricted than its class. R0 itself never supports POST.
    if request.retrieval == RetrievalMode::Once
        && (request.reader == ReachClass::R0 || request.get_only_reader)
    {
        return Ok(LinkDecision {
            verdict: LinkVerdict::NotAvailable,
            label: None,
        });
    }

    if request.level == LinkLevel::L2 && request.passphrase_checked_by_server {
        return Ok(LinkDecision {
            verdict: LinkVerdict::LabeledDowngrade("access control only".to_owned()),
            label: Some("open-sealed".to_owned()),
        });
    }
    let verb_allowed = match request.level {
        LinkLevel::L0 => matches!(request.verb, LinkVerb::View),
        LinkLevel::L1 | LinkLevel::L2 => true,
        LinkLevel::L3 => matches!(request.verb, LinkVerb::View | LinkVerb::Post),
    };
    if !verb_allowed {
        return Ok(LinkDecision {
            verdict: LinkVerdict::NotAvailable,
            label: None,
        });
    }
    if request.level == LinkLevel::L3 && request.plaintext_by_broker {
        return Ok(LinkDecision {
            verdict: LinkVerdict::NotProvided,
            label: None,
        });
    }
    if request.level == LinkLevel::L3 && request.holder_bound {
        return Ok(LinkDecision {
            verdict: LinkVerdict::PreferredHolderBound,
            label: Some("transparent".to_owned()),
        });
    }
    match request.level {
        LinkLevel::L0 => Ok(LinkDecision {
            verdict: LinkVerdict::SafeOnOpeningPath,
            label: None,
        }),
        LinkLevel::L1 | LinkLevel::L2 => {
            if request.reader < ReachClass::R2 {
                return Ok(LinkDecision {
                    verdict: LinkVerdict::NotHostProof,
                    label: None,
                });
            }
            let open_sealed = matches!(request.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
                && request.target_confidentiality == Confidentiality::Sealed
                && !request.approve_on_redeem;
            let verdict = if open_sealed {
                LinkVerdict::LabeledDowngrade("open-sealed while live".to_owned())
            } else if request.earliest_trigger.is_some() {
                LinkVerdict::LabeledDowngrade(
                    "serving expiry only; acquired copies are not recalled".to_owned(),
                )
            } else {
                LinkVerdict::SafeOnOpeningPath
            };
            Ok(LinkDecision {
                verdict,
                label: Some(if open_sealed { "open-sealed" } else { "sealed" }.to_owned()),
            })
        }
        LinkLevel::L3 => {
            if request.reader < ReachClass::R1 {
                return Err(PolicyError::UnsupportedForReachClass);
            }
            let Some(gateway) = request.gateway.as_ref() else {
                return Ok(LinkDecision {
                    verdict: LinkVerdict::NotHostProof,
                    label: None,
                });
            };
            if !gateway.independent() {
                if request.target_host_confidential {
                    return Err(PolicyError::LinkForbidden(
                        LinkForbiddenReason::HostOperatedGateway,
                    ));
                }
                return Ok(LinkDecision {
                    verdict: LinkVerdict::LabeledDowngrade(
                        "gateway operator and services read plaintext".to_owned(),
                    ),
                    label: Some("transparent".to_owned()),
                });
            }
            let verdict = if request.earliest_trigger.is_some() {
                LinkVerdict::LabeledDowngrade(
                    "serving expiry only; acquired copies are not recalled".to_owned(),
                )
            } else {
                LinkVerdict::LabeledDowngrade(
                    "gateway operator and reader services read plaintext".to_owned(),
                )
            };
            Ok(LinkDecision {
                verdict,
                label: Some("transparent".to_owned()),
            })
        }
    }
}

/// The guest role granted by a join link: named-thread send only, no wake or ceiling rights.
pub fn guest_rights() -> BTreeSet<Right> {
    [Right::literal("send")].into_iter().collect()
}

/// The rights a space may let messages from linked platform accounts carry above the guest ceiling
/// (§17.6). Nothing else such a message could ask for is a right it can carry: operations from a
/// platform are always confirmed.
pub const LINKED_CEILING: [&str; 1] = ["wake:normal"];

/// Whether a guest whose join link names `threads` may send a message of `kind` in `thread`
/// (§13.5): text in a named thread, and what a member's endpoint says for itself (its controls,
/// receipts and checkpoints), each of which is judged where it applies. Every other kind needs a
/// right no guest holds.
pub fn guest_may_send(
    threads: &BTreeSet<rtk_types::ThreadId>,
    kind: &rtk_types::Kind,
    thread: rtk_types::ThreadId,
) -> bool {
    use rtk_types::Kind;
    match kind {
        Kind::Text => threads.contains(&thread),
        Kind::Control | Kind::Receipt | Kind::Checkpoint => true,
        _ => false,
    }
}

/// Join mode labels reuse the tier-0 confidentiality vocabulary.
pub type JoinLabel = rtk_types::ConfidentialityLabel;

/// Join-policy inputs and output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinPolicy {
    /// The selected mode.
    pub mode: rtk_proto::JoinMode,
    /// Target confidentiality.
    pub confidentiality: Confidentiality,
    /// Whether admission can be independently verified.
    pub host_independent_admission: bool,
}

/// A join attempt outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinDecision {
    /// A request may enter the airlock.
    RequestAccepted,
    /// An invite is required.
    InviteRequired,
    /// Explicit auto-admit path.
    AutoAdmit,
    /// The selected mode rejects requests.
    NotAdmitted,
}

/// Evaluate join mode and its label consequence.
pub fn evaluate_join_policy(
    policy: &JoinPolicy,
    is_join_request: bool,
) -> (JoinDecision, JoinLabel) {
    let decision = match (policy.mode, is_join_request) {
        (rtk_proto::JoinMode::RequestToJoin, true) => JoinDecision::RequestAccepted,
        (rtk_proto::JoinMode::InviteOnly, true) => JoinDecision::NotAdmitted,
        (rtk_proto::JoinMode::AutoAdmit, true) => JoinDecision::AutoAdmit,
        (_, false) => JoinDecision::InviteRequired,
    };
    let label = if policy.confidentiality == Confidentiality::Transparent {
        JoinLabel::Transparent
    } else if policy.confidentiality == Confidentiality::Sealed
        && policy.host_independent_admission
        && policy.mode != rtk_proto::JoinMode::AutoAdmit
    {
        JoinLabel::HostConfidential
    } else {
        JoinLabel::OpenSealed
    };
    (decision, label)
}

/// Listed spaces default to request-to-join; callers must opt into another mode explicitly.
pub const fn listed_space_join_mode() -> rtk_proto::JoinMode {
    rtk_proto::JoinMode::RequestToJoin
}
