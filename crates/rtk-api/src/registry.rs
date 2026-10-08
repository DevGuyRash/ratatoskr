use crate::{ApiError, ErrorKind, dto::*, outcomes};
use rtk_types::Outcome as F;
use rtk_types::{CapabilityId, Outcome};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

mod sealed {
    pub trait Sealed {}
}
/// Compile-time request/result pairing for the concrete operations in [`ops`].
/// Sealed: adding an operation requires one reviewed entry in this catalogue.
pub trait Operation: sealed::Sealed {
    type Request: Serialize + DeserializeOwned + JsonSchema;
    type Result: Serialize + DeserializeOwned + JsonSchema;
    const ID: OperationId;
    fn spec() -> &'static OperationSpec {
        Self::ID.spec()
    }
    fn response(reply: Reply<Self::Result>) -> Result<Response<Self::Result>, ApiError> {
        let result = Response {
            operation: Self::ID,
            schema: Self::spec().schema_id(),
            reply,
        };
        validate_response(Self::spec(), &result)?;
        Ok(result)
    }
}
/// Only operations with an SSE event contract implement this marker.
pub trait StreamOperation: Operation {}

#[derive(Clone, Copy, Debug)]
enum Profile {
    Read,
    Write,
    Send,
    Request,
    Secret,
    Link,
    Registration,
    Identity,
    Bundle,
    State,
    Gated,
}
impl Profile {
    fn outcomes(self) -> Vec<F> {
        let mut result = vec![
            F::Malformed,
            F::Failed,
            F::PolicyDenied,
            F::PolicyInputStale,
            F::PolicyStaleSyncRequired,
            F::CapabilityAbsent,
            F::CapabilityWithdrawn {
                id: "core".parse().expect("static capability id"),
            },
            F::UnsupportedRequirement {
                id: "core".parse().expect("static capability id"),
            },
            F::UnsupportedRequirementUnqualified,
            F::UnsupportedForReachClass,
            F::BoundViolated {
                parameter: rtk_types::Param::QL,
            },
            F::Overloaded,
            F::TargetUnavailable,
            F::NotFound,
            F::TimedOut,
            F::OutcomeUnknown { reason: None },
        ];
        if !matches!(self, Self::Read | Self::Gated) {
            result.extend([
                F::CeremonyRequired,
                F::SeparationRequired,
                F::JournalUnavailable,
                F::Fenced,
                F::OutcomeUnknown { reason: None },
                F::TimedOut,
                F::ProhibitedCombination {
                    rule: "PC-01".parse().expect("static rule id"),
                },
                F::SignatureInvalid,
                F::NotAdmitted,
            ]);
        }
        match self {
            Self::Read => result.extend([
                F::NotVisible,
                F::Unknown,
                F::OfflineStale,
                F::QuoteHiddenSyncRequired,
                F::TargetMismatch,
                F::NotAdmitted,
            ]),
            Self::Write => result.extend([
                F::CasConflict,
                F::LeavePending,
                F::DeclinedByRecipientPolicy,
            ]),
            Self::Send => result.extend([
                F::UnregisteredTarget,
                F::DurablyQueued,
                F::BudgetDenied,
                F::BudgetUnboundable,
                F::WakeDenied { reason: None },
                F::WakeDowngraded { reason: None },
                F::DeclinedByRecipientPolicy,
                F::BurnedBeforeDelivery,
                F::ExpiredUndelivered,
                F::ExpiredUnacknowledged,
                F::EpochStale,
                F::UnsupportedForRecipient,
                F::HeaderMismatch,
                F::BurnConflictsRetentionFloor,
                F::BurnConflictsAcceptanceContract,
                F::QuoteWeakensClass,
                F::QuoteNotInTarget,
                F::QuoteDeniedByAuthor,
                F::QuoteHiddenSyncRequired,
                F::MentionUnresolved,
                F::NotNotifiedRecipientPolicy,
                F::ValidNotDelivered,
                F::DependencyMissing,
                F::DependencyBurned,
            ]),
            Self::Request => {
                result.extend(Self::Send.outcomes());
                result.extend(Self::Secret.outcomes());
                result.extend([
                    F::DeclinedByExecutor,
                    F::NoWillingExecutor,
                    F::CasConflict,
                    F::ExpiredUnmet,
                    F::Fired,
                    F::Withheld,
                    F::ExtensionBudgetExceeded {
                        axis: rtk_types::MeterAxis::Fuel,
                    },
                ]);
            }
            Self::Secret => result.extend([
                F::SecretUseDenied { reason: None },
                F::SecretBudgetExhausted,
                F::SecretBudgetUnreachable,
                F::UnsupportedForRecipient,
                F::CellWouldSeal,
                F::SecretBudgetZeroVeiledRefused,
                F::TwinNotDistinct,
                F::TwinNotIndependent,
                F::ImportedPendingActivation,
                F::IssuanceAborted,
                F::CasConflict,
                F::DeclinedByRecipientPolicy,
            ]),
            Self::Link => result.extend([
                F::NotVisible,
                F::TargetMismatch,
                F::DeclinedByRecipientPolicy,
                F::QuoteDeniedByAuthor,
                F::UnsupportedForRecipient,
                F::BurnConflictsRetentionFloor,
            ]),
            Self::Registration => result.extend([
                F::DeclinedByRecipientPolicy,
                F::BurnedBeforeDelivery,
                F::Withheld,
                F::UnsupportedForRecipient,
            ]),
            Self::Identity => result.extend([
                F::DeviceDuplicate,
                F::BrokerRecordRegressed,
                F::HandleUnavailable,
                F::HandleRetired,
                F::DeclinedByRecipientPolicy,
                F::LeavePending,
                F::CasConflict,
            ]),
            Self::Bundle => result.extend([
                F::BundleStale,
                F::OfflineStale,
                F::ExpiredUndelivered,
                F::EpochStale,
                F::CasConflict,
                F::HeaderMismatch,
                F::BurnedBeforeDelivery,
            ]),
            Self::State => result.extend([F::CasConflict, F::NotVisible, F::DependencyMissing]),
            Self::Gated => result = vec![F::CapabilityAbsent],
        }
        result.sort_by_key(ToString::to_string);
        result.dedup_by(|a, b| outcomes::same_family(a, b));
        result
    }
}

/// One operation, shared by all surfaces. HTTP POSTs always carry its JSON argument object.
pub struct OperationSpec {
    pub id: OperationId,
    pub description: &'static str,
    pub streaming: bool,
    profile: Profile,
    request: fn(&mut SchemaGenerator) -> Schema,
    response: fn(&mut SchemaGenerator) -> Schema,
    decode: fn(&[u8]) -> Result<Request, ApiError>,
    check_response: fn(&[u8]) -> Result<(), ApiError>,
}
impl OperationSpec {
    /// The MCP name is also the dispatch key; surfaces must not guess its inverse.
    pub fn mcp_name(&self) -> String {
        self.id.as_str().replace(['.', '-'], "_")
    }
    /// The existing inbox ID is retained exactly. Other schema semantics are owned
    /// by this operation catalogue, using the same tier-0 CapabilityId grammar.
    pub fn schema_id(&self) -> CapabilityId {
        if self.id == OperationId::Inbox {
            return rtk_types::capabilities::lookup("cli.json.inbox")
                .expect("tier-0 inbox schema capability")
                .capability_id();
        }
        format!("cli.json.{}", self.id.as_str())
            .parse()
            .expect("static operation IDs satisfy capability grammar")
    }
    pub fn path(&self) -> String {
        format!("/v1/operations/{}", self.id.as_str())
    }
    pub fn read_only(&self) -> bool {
        matches!(self.profile, Profile::Read)
    }
    pub fn outcomes(&self) -> Vec<F> {
        let mut result = self.profile.outcomes();
        use OperationId::*;
        match self.id {
            MessageRead | AttachmentRead | Inbox | InboxWatch | MessageSearch | LocatorResolve
            | LinkOpen | LinkRedeem | NoticeList => {
                result.extend([
                    F::TargetBurned,
                    F::ViewConsumedUnconfirmed,
                    F::DecryptFailed,
                ]);
            }
            SecretUse | SecretRelay => result.push(F::DecryptFailed),
            _ => {}
        }
        if matches!(self.id, Ack | ThreadCreate | StateWrite | Andon) {
            result.push(F::DurablyQueued);
        }
        if self.id == StateWrite {
            result.push(F::EpochStale);
        }
        result.sort_by_key(ToString::to_string);
        result.dedup_by(|a, b| outcomes::same_family(a, b));
        result
    }
    pub fn allows(&self, outcome: &Outcome) -> bool {
        self.outcomes()
            .iter()
            .any(|allowed| outcomes::same_family(allowed, outcome))
    }
    /// D1 pairing is unavailable; a missing media review record only affects call assurance.
    pub fn build_refusal_reason(&self) -> Option<&'static str> {
        (self.id == OperationId::Pair).then_some("no-vetting-record:cpace")
    }
    pub fn build_refusal(&self) -> Option<Outcome> {
        matches!(self.profile, Profile::Gated).then_some(Outcome::CapabilityAbsent)
    }
    pub fn request_schema(&self) -> Value {
        self.standalone(false)
    }
    pub fn response_schema(&self) -> Value {
        self.standalone(true)
    }
    fn standalone(&self, response: bool) -> Value {
        let mut g = SchemaGenerator::default();
        let body = if response {
            self.response_in(&mut g)
        } else {
            (self.request)(&mut g)
        };
        let mut root = serde_json::to_value(body).expect("schema is JSON");
        if !response {
            if let Some(name) = root
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.strip_prefix("#/$defs/"))
            {
                root = g.definitions()[name].clone();
            }
        }
        root["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
        root["$id"] = json!(format!(
            "urn:ratatoskr:{}:{}",
            self.schema_id(),
            if response { "response" } else { "request" }
        ));
        root["$defs"] = json!(g.definitions());
        root
    }
    pub(crate) fn request_in(&self, g: &mut SchemaGenerator) -> Schema {
        (self.request)(g)
    }
    pub(crate) fn response_in(&self, g: &mut SchemaGenerator) -> Schema {
        let native = (self.response)(g);
        let mut constraints = json!({"properties":{
            "operation":{"const": self.id.as_str()}, "schema":{"const": self.schema_id()},
            "reply":{"if":{"properties":{"status":{"const":"reported"}}, "required":["status"]},
                "then":{"allOf":[{
                    "if":{"properties":{"outcome":{"const":"ceremony-required"}},"required":["outcome"]},
                    "then":{"properties":{"proposal_id":{"not":{"type":"null"}}},"required":["proposal_id"]}
                }, {
                    "if":{"properties":{"outcome":{"const":"overloaded"}},"required":["outcome"]},
                    "then":{"properties":{"retry_after":{"not":{"type":"null"}}},"required":["retry_after"]}
                }]}}
        }});
        if self.build_refusal().is_some() {
            constraints["properties"]["reply"] = json!({"properties":{"status":{"const":"reported"},"outcome":{"const":"capability-absent"},"result":{"type":"null"},"reason":{"const":self.build_refusal_reason()}},"required":["status","outcome","result","reason"]});
        }
        schemars::json_schema!({"allOf":[native,constraints]})
    }
    /// Decode untrusted arguments, checking framing size, closed DTO fields and native IDs.
    pub fn decode_request(&self, bytes: &[u8]) -> Result<Request, ApiError> {
        bounded(bytes)?;
        (self.decode)(bytes)
    }
    /// Check a complete server/CLI/MCP response against the same typed contract.
    pub fn validate_response(&self, bytes: &[u8]) -> Result<(), ApiError> {
        bounded(bytes)?;
        (self.check_response)(bytes)
    }
}
pub(crate) fn bounded(bytes: &[u8]) -> Result<(), ApiError> {
    if bytes.len() > MAX_JSON_BYTES {
        Err(ApiError::new(ErrorKind::SizeLimit))
    } else {
        Ok(())
    }
}
pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    bounded(bytes)?;
    serde_json::from_slice(bytes).map_err(|_| ApiError::new(ErrorKind::InvalidInput))
}
pub(crate) fn validate_response<T>(
    spec: &OperationSpec,
    response: &Response<T>,
) -> Result<(), ApiError> {
    if response.operation != spec.id || response.schema != spec.schema_id() {
        return Err(ApiError::new(ErrorKind::InvalidResponse));
    }
    match &response.reply {
        Reply::Completed { .. } if spec.build_refusal().is_some() => {
            return Err(ApiError::new(ErrorKind::InvalidResponse));
        }
        Reply::Reported {
            outcome,
            proposal_id,
            retry_after,
            reason,
            result,
            ..
        } if !spec.allows(outcome)
            || (*outcome == Outcome::CeremonyRequired && proposal_id.is_none())
            || (*outcome == Outcome::Overloaded && retry_after.is_none())
            || (spec.build_refusal().is_some()
                && (result.is_some() || reason.as_deref() != spec.build_refusal_reason())) =>
        {
            return Err(ApiError::new(ErrorKind::InvalidResponse));
        }
        _ => {}
    }
    Ok(())
}
macro_rules! stream_marker {
    (true, $name:ident) => {
        impl StreamOperation for $name {}
    };
    (false, $name:ident) => {};
}
macro_rules! catalogue {
    ($( $name:ident: $id:literal, $req:ty => $res:ty, $profile:ident, $stream:tt, $description:literal; )+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
        pub enum OperationId { $(#[serde(rename = $id)] $name,)+ }
        impl OperationId {
            pub const ALL: &'static [Self] = &[$(Self::$name,)+];
            pub const fn as_str(self) -> &'static str { match self { $(Self::$name => $id,)+ } }
            pub fn spec(self) -> &'static OperationSpec { &CATALOGUE[self as usize] }
        }
        impl std::fmt::Display for OperationId { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.as_str()) } }
        impl std::str::FromStr for OperationId {
            type Err = ApiError;
            fn from_str(text: &str) -> Result<Self,Self::Err> { match text { $($id => Ok(Self::$name),)+ _ => Err(ApiError::new(ErrorKind::UnknownOperation)) } }
        }
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
        #[serde(tag = "operation", content = "arguments", deny_unknown_fields)]
        pub enum Request { $(#[serde(rename = $id)] $name($req),)+ }
        impl Request {
            pub fn operation(&self) -> OperationId { match self { $(Self::$name(_) => OperationId::$name,)+ } }
            pub fn from_json(bytes: &[u8]) -> Result<Self,ApiError> { decode(bytes) }
            /// Encode only the operation's arguments, checking the transport contract.
            pub fn arguments_json(&self) -> Result<Vec<u8>,ApiError> {
                let bytes = match self { $(Self::$name(args) => serde_json::to_vec(args),)+ }
                    .map_err(|_| ApiError::new(ErrorKind::InvalidInput))?;
                self.operation().spec().decode_request(&bytes)?;
                Ok(bytes)
            }
        }
        /// Concrete, zero-sized operation markers. These are not plugins or execution handlers.
        pub mod ops {
            use super::*;
            $(pub struct $name;
              impl sealed::Sealed for $name {}
              impl Operation for $name { type Request = $req; type Result = $res; const ID: OperationId = OperationId::$name; }
              stream_marker!($stream, $name);
            )+
        }
        static CATALOGUE: &[OperationSpec] = &[$(OperationSpec {
            id: OperationId::$name, description: $description,
            streaming: $stream, profile: Profile::$profile,
            request: |g| g.subschema_for::<$req>(), response: |g| g.subschema_for::<Response<$res>>(),
            decode: |b| decode::<$req>(b).map(Request::$name),
            check_response: |b| {
                let response = decode::<Response<$res>>(b).map_err(|_| ApiError::new(ErrorKind::InvalidResponse))?;
                validate_response(OperationId::$name.spec(), &response)
            },
        },)+];
    };
}

pub fn operations() -> &'static [OperationSpec] {
    CATALOGUE
}
pub fn operation(id: &str) -> Result<&'static OperationSpec, ApiError> {
    Ok(id.parse::<OperationId>()?.spec())
}

/// Resolve exactly the name emitted by `mcp_tools`, including IDs containing hyphens.
pub fn operation_for_tool(name: &str) -> Result<&'static OperationSpec, ApiError> {
    operations()
        .iter()
        .find(|spec| spec.mcp_name() == name)
        .ok_or_else(|| ApiError::new(ErrorKind::UnknownOperation))
}

// Each line is one user-facing operation, including commands that remain build-gated.
// Adding a row updates dispatch, typed client bindings and both generated documents.
catalogue! {
    Evidence: "evidence", Empty => EvidenceResult, Read, false, "Read the exact build and configuration evidence manifest, including uncovered combinations.";
    SpacePolicySetEnvelope: "space.policy.set_envelope", EnvelopeRequest => Committed, Identity, false, "Sequence the complete retention envelope and burn, reporting and auditor policy.";
    SpaceLegalHoldApply: "space.legal_hold.apply", LegalHoldRequest => Committed, Identity, false, "Raise the retention floor and, when required, ceiling for messages not already deleted.";
    CallSetSpeakingMode: "call.set_speaking_mode", SpeakingModeRequest => Committed, Write, false, "Sequence the space's visible or hidden speaking policy; never silently downgrade a call.";
    ApprovalRevoke: "approval.revoke", MessageRequest => ApprovalRevocationResult, Write, false, "Revoke an approval before its commit point, reporting when the operation can no longer be stopped.";
    SubscriptionRequest: "subscription.request", crate::dto::SubscriptionRequest => SendResult, Send, false, "Offer a thread subscription to a principal; expands delivery audience and grants no authority.";
    ReputationInspect: "reputation.inspect", PageRequest => Page<ReputationInput>, Read, false, "Read the caller's local reputation inputs and whether their evidence survives.";
    ReputationRespond: "reputation.respond", ReputationResponseRequest => SendResult, Send, false, "Attach the subject's response to a local reputation input; no global score exists.";
    HandleIssue: "handle.issue", HandleIssueRequest => HandleResult, Identity, false, "Ask the org authority to issue a handle under controller policy and non-reuse rules.";
    HandleRename: "handle.rename", HandleRenameRequest => HandleResult, Identity, false, "Rename within the same org with optional bounded forwarding and permanent retirement.";
    Up: "up", UpRequest => UpResult, Identity, false, "Bootstrap identity, recovery ceremony and a solo space.";
    Install: "install", InstallRequest => Empty, Identity, false, "Install the signed distribution with platform consent.";
    DaemonStart: "daemon.start", DaemonRequest => crate::dto::DaemonStatus, Identity, false, "Start a daemon role through the supervisor.";
    DaemonStop: "daemon.stop", DaemonRequest => crate::dto::DaemonStatus, Write, false, "Stop a daemon role with owned-task cleanup.";
    DaemonStatus: "daemon.status", Empty => crate::dto::DaemonStatus, Read, false, "Read daemon roles and earned platform classes.";
    Run: "run", RunRequest => RunResult, Secret, false, "Launch an agent with scoped per-process secret mounts.";
    SpaceCreate: "space.create", SpaceCreateRequest => SpaceView, Identity, false, "Create a space from a template and explicit policy.";
    SpaceList: "space.list", PageRequest => Page<SpaceView>, Read, false, "List spaces visible to the caller.";
    SpaceGet: "space.get", SpaceRequest => SpaceView, Read, false, "Read a visible space and its earned label.";
    SpaceUpdate: "space.update", SpaceUpdateRequest => SpaceView, Identity, false, "Sequence a space policy change under its generation.";
    SpaceLeave: "space.leave", SpaceRequest => Committed, Identity, false, "Leave a space, reporting pending removal honestly.";
    SpaceInvite: "space.invite", MemberRequest => ProposalView, Identity, false, "Propose an invitation to a known principal.";
    SpaceRemove: "space.remove", MemberRequest => Committed, Identity, false, "Remove a principal under membership policy.";
    SpaceFork: "space.fork", ForkRequest => SpaceView, Send, false, "Create a derived space with re-encrypted, attributed history.";
    ThreadCreate: "thread.create", ThreadCreateRequest => ThreadView, Write, false, "Create a thread with a sealed title.";
    ThreadList: "thread.list", PageRequest => Page<ThreadView>, Read, false, "List visible threads in a space.";
    ThreadFollow: "thread.follow", ThreadRequest => Empty, Write, false, "Follow a thread for local delivery.";
    ThreadUnfollow: "thread.unfollow", ThreadRequest => Empty, Write, false, "Stop following a thread.";
    TemplateList: "template.list", Empty => Vec<TemplateView>, Read, false, "List available space templates.";
    TemplateGet: "template.get", TemplateRequest => TemplateView, Read, false, "Read a capability-identified template.";
    TemplateApply: "template.apply", TemplateApplyRequest => SpaceView, Identity, false, "Instantiate a space template after policy checks.";
    Dm: "dm", DmRequest => SpaceView, Identity, false, "Open a direct space with contact consent.";
    Pair: "pair", PairRequest => Empty, Gated, false, "Pairing is unproven in this build; returns capability-absent.";
    Join: "join", JoinRequest => RequestView, Identity, false, "Request admission with signed join consent.";
    JoinApprove: "join.approve", JoinDecisionRequest => Committed, Identity, false, "Decide a pending join request through the required ceremony.";
    MessageSend: "message.send", MessageSendRequest => SendResult, Send, false, "Send prose with replies, quotes, mentions, locators and attachments.";
    MessageRead: "message.read", MessageRequest => MessageView, Read, false, "Read authorized message content after burn gates.";
    MessageEdit: "message.edit", MessageEditRequest => SendResult, Send, false, "Supersede a text message without editing a typed request.";
    MessageCrossPost: "message.cross-post", MessageCopyRequest => Vec<SendResult>, Send, false, "Re-encrypt messages into another space with provenance and consent.";
    MessageSearch: "message.search", SearchRequest => Page<MessageView>, Read, false, "Search the authorized local message index.";
    AttachmentRead: "attachment.read", AttachmentReadRequest => AttachmentChunk, Read, false, "Read an authorized attachment range.";
    Inbox: "inbox", InboxRequest => InboxPage, Read, false, "Read or long-poll validated inbox entries.";
    InboxWatch: "inbox.watch", InboxRequest => InboxPage, Read, true, "Stream validated inbox pages over SSE.";
    Ack: "ack", AckRequest => Committed, Write, false, "Record a member acknowledgment.";
    RequestSubmit: "request.submit", RequestSubmitRequest => RequestView, Request, false, "Submit a typed domain request with a required deadline.";
    RequestGet: "request.get", RequestRef => RequestView, Read, false, "Read operational, acceptance and dispute state.";
    RequestCancel: "request.cancel", CancelRequest => RequestView, Request, false, "Cancel a request tree with cooperative cleanup.";
    RequestDispute: "request.dispute", DisputeRequest => RequestView, Request, false, "Dispute a result with accountable evidence.";
    RequestResolve: "request.resolve", DisputeRequest => RequestView, Request, false, "Resolve a dispute under the named authority.";
    RequestRedrive: "request.redrive", RequestRef => RequestView, Request, false, "Deliberately redrive dead-lettered work after reauthorization.";
    Claim: "claim", ClaimRequest => ClaimResult, Request, false, "Claim work with a fenced generation and lease.";
    ClaimRenew: "claim.renew", ClaimRequest => ClaimResult, Request, false, "Renew the current claim without reviving a stale holder.";
    ClaimRelease: "claim.release", ClaimRequest => Committed, Request, false, "Release a claim under its current generation.";
    Result: "result", ResultRequest => RequestView, Request, false, "Return a typed result under the current claim.";
    Accept: "accept", AcceptRequest => RequestView, Request, false, "Accept a result with signed, referenced evidence.";
    Approve: "approve", ApproveRequest => ProposalView, Write, false, "Propose or submit an approval; absent ceremony returns a proposal ID.";
    Confirm: "confirm", ConfirmRequest => Committed, Identity, false, "Verify a signed ceremony confirmation on an authenticated ceremony path.";
    ProposalGet: "proposal.get", ProposalRequest => ProposalView, Read, false, "Fetch typed fields for local ceremony rendering.";
    Reconcile: "reconcile", ReconcileRequest => Committed, Request, false, "Record confirmed-done, confirmed-not-done or abandoned in the canonical signed record.";
    ReactionSend: "reaction.send", ReactionRequest => SendResult, Send, false, "Send an informational reaction with no authority or wake.";
    ProgressSend: "progress.send", ProgressRequest => SendResult, Send, false, "Report sealed progress on a request.";
    Explain: "explain", ExplainRequest => ExplainResult, Read, false, "Explain an authorized item and optionally render Mermaid locally.";
    Preflight: "preflight", PreflightRequest => PreflightResult, Read, false, "Evaluate a proposed action on a named snapshot without consuming state.";
    Rehearse: "rehearse", RehearseRequest => RehearseResult, Read, false, "Run deterministic harness scenarios and return replayable evidence.";
    RoleList: "role.list", PageRequest => Page<RoleView>, Read, false, "List visible role documents.";
    RoleGet: "role.get", RoleRequest => RoleView, Read, false, "Read a role and version.";
    RoleCreate: "role.create", RoleWriteRequest => RoleView, Identity, false, "Create a sequenced role document.";
    RoleEdit: "role.edit", RoleWriteRequest => RoleView, Identity, false, "Replace a role at the expected generation.";
    RoleReplaceAuthority: "role.replace-authority", RoleWriteRequest => RoleView, Identity, false, "Replace effective authority under governance checks.";
    GrantIssue: "grant.issue", GrantRequest => GrantView, Identity, false, "Issue a scoped grant; credentials never appear in JSON.";
    GrantRevoke: "grant.revoke", GrantRevokeRequest => Committed, Identity, false, "Revoke a grant journal-first.";
    GrantList: "grant.list", PageRequest => Page<GrantView>, Read, false, "List authorized grant metadata.";
    ConsentList: "consent.list", ConsentRequest => ConsentView, Read, false, "Read a visible signed consent manifest.";
    ConsentNarrow: "consent.narrow", ConsentNarrowRequest => Committed, Identity, false, "Apply a device-signed consent narrowing.";
    ConsentLoosen: "consent.loosen", ControllerStatementRequest => Committed, Identity, false, "Apply a controller-signed consent loosening through ceremony.";
    ConsentReplace: "consent.replace", ControllerStatementRequest => Committed, Identity, false, "Compare-and-set a controller consent manifest.";
    ConsentBridgeOptIn: "consent.bridge-opt-in", ControllerStatementRequest => Committed, Identity, false, "Opt into a named bridge under controller threshold and expiry rules.";
    ConsentWithdraw: "consent.withdraw", ConsentNarrowRequest => Committed, Identity, false, "Withdraw future consent without claiming recall of previous disclosures.";
    ConsentAnswer: "consent.answer", ControllerStatementRequest => Committed, Identity, false, "Answer an airlock ask with the canonical controller statement.";
    ConsentDerivativeRelax: "consent.derivative-relax", ControllerStatementRequest => Committed, Identity, false, "Authorize a relaxation for future derivatives only.";
    ControllerGet: "controller.get", PrincipalRequest => ControllerView, Read, false, "Read public controller keys, thresholds and pending proposals.";
    ControllerChange: "controller.change", ControllerStatementRequest => Committed, Identity, false, "Propose or commit a threshold-verified controller-set change.";
    ControllerVeto: "controller.veto", ControllerStatementRequest => Committed, Identity, false, "Veto a pending controller change with the canonical statement.";
    ControllerRevert: "controller.revert", ControllerStatementRequest => Committed, Identity, false, "Revert a suspect controller range under recovery policy.";
    LinkCreate: "link.create", LinkCreateRequest => LinkView, Link, false, "Create a declared link with an explicit level, verb and expiry.";
    LinkGet: "link.get", LinkRequest => LinkView, Read, false, "Read public link metadata.";
    LinkList: "link.list", PageRequest => Page<LinkView>, Read, false, "List links visible to the caller.";
    LinkOpen: "link.open", LinkOpenRequest => Page<MessageView>, Link, false, "Open a link using an existing scoped credential reference.";
    LinkRedeem: "link.redeem", LinkOpenRequest => Page<MessageView>, Link, false, "Explicitly redeem a once-mode link; GET never consumes it.";
    LinkPost: "link.post", LinkPostRequest => Committed, Link, false, "Post ciphertext to a drop box under send idempotency.";
    LinkRevoke: "link.revoke", LinkRequest => Committed, Link, false, "Revoke future link service without claiming recall.";
    Paste: "paste", PasteRequest => LinkView, Link, false, "Create an authenticated transient-space paste; anonymous pastes do not exist.";
    Locate: "locate", LocateRequest => LocateResult, Read, false, "Create a non-authorizing locator for a visible object.";
    LocatorResolve: "locator.resolve", LocatorResolveRequest => MessageView, Read, false, "Resolve a locator with uniform not-visible for private or unknown targets.";
    StateRead: "state.read", StateReadRequest => StateValue, Read, false, "Read a current register value.";
    StateWrite: "state.write", StateWriteRequest => StateValue, State, false, "Write a register with compare-and-set semantics.";
    StateHistory: "state.history", StateReadRequest => Page<StateValue>, Read, false, "Read retained register history.";
    StateWatch: "state.watch", StateReadRequest => StateValue, Read, true, "Stream register updates over SSE.";
    SecretPut: "secret.put", SecretPutRequest => SecretIngestPlan, Secret, false, "Prepare metadata-only ingestion; stream the value directly to the custodian.";
    SecretList: "secret.list", PageRequest => Page<SecretView>, Read, false, "List canonical non-secret handles.";
    SecretGet: "secret.get", SecretRequest => SecretView, Read, false, "Inspect a handle and its allowed uses, never its value.";
    SecretUse: "secret.use", SecretUseRequest => SecretUseResult, Secret, false, "Use a handle through an authorized bound or contained adapter.";
    SecretRelay: "secret.relay", SecretRelayRequest => SecretView, Secret, false, "Relay a handle with policy intersection and budget transfer.";
    SecretReserve: "secret.reserve", SecretReserveRequest => Committed, Secret, false, "Reserve a sequenced secret-budget slice.";
    SecretPolicy: "secret.policy", SecretPolicyRequest => Committed, Secret, false, "Change secret policy using a signed controller statement.";
    SecretRevoke: "secret.revoke", SecretRequest => Committed, Secret, false, "Revoke future secret use journal-first.";
    SecretReveal: "secret.reveal", SecretRevealRequest => ProposalView, Secret, false, "Propose a separated reveal; no value can be returned by this API.";
    WebhookRegister: "webhook.register", WebhookRegisterRequest => WebhookView, Registration, false, "Register a webhook with its origin, effect stance and approval.";
    WebhookGet: "webhook.get", RegistrationRequest => WebhookView, Read, false, "Read a webhook declaration and verification state.";
    WebhookList: "webhook.list", PageRequest => Page<WebhookView>, Read, false, "List visible webhook registrations.";
    WebhookRemove: "webhook.remove", RegistrationRequest => Committed, Registration, false, "Remove a webhook registration journal-first.";
    WebhookVerify: "webhook.verify", RegistrationRequest => WebhookView, Registration, false, "Reverify sink control at its origin under network policy.";
    WebhookRotate: "webhook.rotate", WebhookRotateRequest => WebhookView, Registration, false, "Rotate signing material with queued-event overlap and origin revalidation.";
    WebhookRedrive: "webhook.redrive", WebhookRedriveRequest => Committed, Registration, false, "Deliberately redrive a dead-lettered event after all gates are rechecked.";
    BridgeAttach: "bridge.attach", BridgeAttachRequest => BridgeView, Registration, false, "Attach a declared bridge; this never grants author opt-in.";
    BridgeDetach: "bridge.detach", RegistrationRequest => Committed, Registration, false, "Detach a bridge journal-first.";
    BridgeList: "bridge.list", PageRequest => Page<BridgeView>, Read, false, "List visible bridge attachments and plaintext recipients.";
    BridgeLink: "bridge.link", BridgeLinkRequest => ProposalView, Identity, false, "Prepare a two-sided platform-account-linking ceremony.";
    BridgeConfirm: "bridge.confirm", ConfirmRequest => Committed, Identity, false, "Confirm a bridge-proposed operation on the principal's enrolled device.";
    NotifyAdd: "notify.add", NotifyAddRequest => NotifyView, Registration, false, "Register the caller's fixed-schema platform notifications.";
    NotifyRemove: "notify.remove", RegistrationRequest => Committed, Registration, false, "Remove a notification registration journal-first.";
    NotifyList: "notify.list", PageRequest => Page<NotifyView>, Read, false, "List the caller's notification registrations.";
    GatewayStart: "gateway.start", GatewayRequest => GatewayView, Registration, false, "Start the gateway with an explicit operator and infrastructure declaration.";
    GatewayStatus: "gateway.status", Empty => GatewayView, Read, false, "Read the gateway's declared plaintext inventory.";
    GatewayStop: "gateway.stop", Empty => Empty, Write, false, "Stop gateway service without weakening delegate isolation.";
    DelegateCreate: "delegate.create", DelegateCreateRequest => DelegateView, Identity, false, "Create a scoped delegate and separated credential handoff.";
    DelegateRevoke: "delegate.revoke", PrincipalRequest => Committed, Identity, false, "Revoke a delegate and its future actions.";
    CallStart: "call.start", CallStartRequest => CallView, Write, false, "Execute the call operation; media assurance is unproven until reviewed.";
    CallJoin: "call.join", CallRequest => CallView, Write, false, "Execute the call operation; media assurance is unproven until reviewed.";
    CallLeave: "call.leave", CallRequest => CallView, Write, false, "Execute the call operation; media assurance is unproven until reviewed.";
    CallEnd: "call.end", CallRequest => CallView, Write, false, "Execute the call operation; media assurance is unproven until reviewed.";
    CallMute: "call.mute", CallControlRequest => CallView, Write, false, "Execute the call operation; media assurance is unproven until reviewed.";
    CallRecord: "call.record", CallRecordRequest => ProposalView, Write, false, "Execute the call operation; media assurance is unproven until reviewed.";
    BlobWrite: "blob.write", BlobWriteRequest => BlobStatus, Write, false, "Stage a bounded chunk in the authenticated caller's namespace; offsets are contiguous and retries must match stored bytes.";
    BlobRead: "blob.read", BlobReadRequest => AttachmentChunk, Read, false, "Read a bounded range of the caller's staged export; an ID is never authority across callers.";
    BlobRemove: "blob.remove", BlobRequest => Empty, Write, false, "Discard the caller's staged transfer; the daemon also expires abandoned transfers.";
    BundleExport: "bundle.export", BundleExportRequest => BlobStatus, Bundle, false, "Export signed numbered bundles with freshness stamps.";
    BundleImport: "bundle.import", BundleImportRequest => BundleResult, Bundle, false, "Import bounded bundles idempotently through the normal validators.";
    NoticePost: "notice.post", NoticeRequest => SendResult, Send, false, "Post an expiring scoped notice.";
    NoticeList: "notice.list", PageRequest => Page<MessageView>, Read, false, "Read active notices for a briefing.";
    Andon: "andon", AndonRequest => Committed, Write, false, "Pause, resume or force-close a scope with canonical control data.";
    Interrupt: "interrupt", InterruptRequest => Committed, Send, false, "Request a cooperative interrupt with its deadline.";
    Burn: "burn", BurnRequest => Committed, Send, false, "Request an authorized burn without asserting third-party deletion.";
    Checkpoint: "checkpoint", CheckpointRequest => CheckpointResult, Write, false, "Create a signed chain checkpoint.";
    Enroll: "enroll", EnrollRequest => EnrollmentResult, Identity, false, "Prepare enrollment with separated secret-material handling.";
    DeviceList: "device.list", PrincipalRequest => Vec<DeviceView>, Read, false, "List canonical signed device certificates.";
    DeviceGet: "device.get", DeviceRequest => DeviceView, Read, false, "Read a signed device certificate.";
    DeviceRevoke: "device.revoke", DeviceRequest => Committed, Identity, false, "Revoke a device journal-first.";
    DeviceRotate: "device.rotate", DeviceRequest => EnrollmentResult, Identity, false, "Prepare a device-key rotation without exposing private keys.";
    KeyList: "key.list", PrincipalRequest => Vec<KeyView>, Read, false, "List public key material and role bindings.";
    KeyBind: "key.bind", ControllerStatementRequest => Committed, Identity, false, "Bind an external key to a role through the required ceremony.";
    KeyRevoke: "key.revoke", KeyRequest => Committed, Identity, false, "Revoke a key in its exact authority scope.";
    Recover: "recover", RecoverRequest => ProposalView, Identity, false, "Prepare recovery on the separated recovery channel.";
    Report: "report", ReportRequest => SendResult, Send, false, "Create a franked report for the named moderator.";
    IntroductionSend: "introduction.send", IntroductionRequest => SendResult, Send, false, "Introduce known principals under recipient contact consent.";
    DirectorySearch: "directory.search", DirectorySearchRequest => Page<CardResult>, Read, false, "Search published space cards; no people search is exposed.";
    HandleResolve: "handle.resolve", HandleRequest => HandleResult, Read, false, "Resolve a known handle exactly without enumeration.";
}
