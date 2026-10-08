use crate::{
    ApiError, ErrorKind,
    dto::*,
    outcomes::{self, OutcomeFamily as F},
};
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
            F::CapabilityWithdrawn,
            F::UnsupportedRequirement,
            F::UnsupportedRequirementUnqualified,
            F::UnsupportedForReachClass,
            F::BoundViolated,
            F::Overloaded,
            F::TargetUnavailable,
            F::NotFound,
            F::TimedOut,
            F::OutcomeUnknown,
        ];
        if !matches!(self, Self::Read | Self::Gated) {
            result.extend([
                F::CeremonyRequired,
                F::SeparationRequired,
                F::JournalUnavailable,
                F::Fenced,
                F::OutcomeUnknown,
                F::TimedOut,
                F::ProhibitedCombination,
                F::SignatureInvalid,
                F::NotAdmitted,
            ]);
        }
        match self {
            Self::Read => result.extend([
                F::NotVisible,
                F::TargetBurned,
                F::Unknown,
                F::OfflineStale,
                F::QuoteHiddenSyncRequired,
                F::ViewConsumedUnconfirmed,
                F::DecryptFailed,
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
                F::WakeDenied,
                F::WakeDowngraded,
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
                    F::ExtensionBudgetExceeded,
                ]);
            }
            Self::Secret => result.extend([
                F::SecretUseDenied,
                F::SecretBudgetExhausted,
                F::SecretBudgetUnreachable,
                F::UnsupportedForRecipient,
                F::CellWouldSeal,
                F::SecretBudgetZeroVeiledRefused,
                F::TwinNotDistinct,
                F::TwinNotIndependent,
                F::DecryptFailed,
                F::ImportedPendingActivation,
                F::IssuanceAborted,
                F::CasConflict,
                F::DeclinedByRecipientPolicy,
            ]),
            Self::Link => result.extend([
                F::NotVisible,
                F::TargetBurned,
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
        result.sort();
        result.dedup();
        result
    }
}

/// One operation, shared by all surfaces. HTTP POSTs always carry its JSON argument object.
pub struct OperationSpec {
    pub id: OperationId,
    pub cli: &'static str,
    pub description: &'static str,
    pub streaming: bool,
    pub read_only: bool,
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
    pub fn outcomes(&self) -> Vec<F> {
        self.profile.outcomes()
    }
    pub fn allows(&self, outcome: &Outcome) -> bool {
        outcomes::family(outcome).is_some_and(|family| self.outcomes().contains(&family))
    }
    /// The D1 pairing and unreviewed call build gates are explicit contracts, never offers.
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
        json!({"$schema":"https://json-schema.org/draft/2020-12/schema", "$id":format!("urn:ratatoskr:{}:{}", self.schema_id(), if response {"response"} else {"request"}), "type":"object", "allOf":[body], "$defs":g.definitions()})
    }
    pub(crate) fn request_in(&self, g: &mut SchemaGenerator) -> Schema {
        (self.request)(g)
    }
    pub(crate) fn response_in(&self, g: &mut SchemaGenerator) -> Schema {
        let native = (self.response)(g);
        let outcome = outcomes::schema(&self.outcomes());
        let mut constraints = json!({"properties":{
            "operation":{"const": self.id.as_str()}, "schema":{"const": self.schema_id()},
            "reply":{"if":{"properties":{"status":{"const":"reported"}}, "required":["status"]},
                "then":{"properties":{"outcome":outcome}, "allOf":[{
                    "if":{"properties":{"outcome":{"const":"ceremony-required"}},"required":["outcome"]},
                    "then":{"properties":{"proposal_id":{"not":{"type":"null"}}},"required":["proposal_id"]}
                }]}}
        }});
        if self.build_refusal().is_some() {
            constraints["properties"]["reply"] = json!({"properties":{"status":{"const":"reported"},"outcome":{"const":"capability-absent"},"result":{"type":"null"}},"required":["status","outcome","result"]});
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
            result,
            ..
        } if !spec.allows(outcome)
            || (*outcome == Outcome::CeremonyRequired && proposal_id.is_none())
            || (spec.build_refusal().is_some() && result.is_some()) =>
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
    ($( $name:ident: $id:literal, $cli:literal, $req:ty => $res:ty, $profile:ident, $stream:tt, $read:literal, $description:literal; )+) => {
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
            id: OperationId::$name, cli: $cli, description: $description,
            streaming: $stream, read_only: $read, profile: Profile::$profile,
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
    Up: "up", "up", UpRequest => UpResult, Identity, false, false, "Bootstrap identity, recovery ceremony and a solo space.";
    Install: "install", "install", InstallRequest => Empty, Identity, false, false, "Install the signed distribution with platform consent.";
    DaemonStart: "daemon.start", "daemon start", DaemonRequest => crate::dto::DaemonStatus, Identity, false, false, "Start a daemon role through the supervisor.";
    DaemonStop: "daemon.stop", "daemon stop", DaemonRequest => crate::dto::DaemonStatus, Write, false, false, "Stop a daemon role with owned-task cleanup.";
    DaemonStatus: "daemon.status", "daemon status", Empty => crate::dto::DaemonStatus, Read, false, true, "Read daemon roles and earned platform classes.";
    Run: "run", "run", RunRequest => RunResult, Secret, false, false, "Launch an agent with scoped per-process secret mounts.";
    SpaceCreate: "space.create", "space create", SpaceCreateRequest => SpaceView, Identity, false, false, "Create a space from a template and explicit policy.";
    SpaceList: "space.list", "space list", PageRequest => Page<SpaceView>, Read, false, true, "List spaces visible to the caller.";
    SpaceGet: "space.get", "space get", SpaceRequest => SpaceView, Read, false, true, "Read a visible space and its earned label.";
    SpaceUpdate: "space.update", "space update", SpaceUpdateRequest => SpaceView, Identity, false, false, "Sequence a space policy change under its generation.";
    SpaceLeave: "space.leave", "space leave", SpaceRequest => Committed, Identity, false, false, "Leave a space, reporting pending removal honestly.";
    SpaceInvite: "space.invite", "space invite", MemberRequest => ProposalView, Identity, false, false, "Propose an invitation to a known principal.";
    SpaceRemove: "space.remove", "space remove", MemberRequest => Committed, Identity, false, false, "Remove a principal under membership policy.";
    SpaceFork: "space.fork", "space fork", ForkRequest => SpaceView, Send, false, false, "Create a derived space with re-encrypted, attributed history.";
    ThreadCreate: "thread.create", "space thread create", ThreadCreateRequest => ThreadView, Write, false, false, "Create a thread with a sealed title.";
    ThreadList: "thread.list", "space thread list", PageRequest => Page<ThreadView>, Read, false, true, "List visible threads in a space.";
    ThreadFollow: "thread.follow", "space thread follow", ThreadRequest => Empty, Write, false, false, "Follow a thread for local delivery.";
    ThreadUnfollow: "thread.unfollow", "space thread unfollow", ThreadRequest => Empty, Write, false, false, "Stop following a thread.";
    TemplateList: "template.list", "template list", Empty => Vec<TemplateView>, Read, false, true, "List available space templates.";
    TemplateGet: "template.get", "template get", TemplateRequest => TemplateView, Read, false, true, "Read a capability-identified template.";
    TemplateApply: "template.apply", "template apply", TemplateApplyRequest => SpaceView, Identity, false, false, "Instantiate a space template after policy checks.";
    Dm: "dm", "dm", DmRequest => SpaceView, Identity, false, false, "Open a direct space with contact consent.";
    Pair: "pair", "pair", Empty => Empty, Gated, false, false, "Pairing is unproven in this build; returns capability-absent.";
    Join: "join", "join", JoinRequest => RequestView, Identity, false, false, "Request admission with signed join consent.";
    JoinApprove: "join.approve", "join approve", JoinDecisionRequest => Committed, Identity, false, false, "Decide a pending join request through the required ceremony.";
    MessageSend: "message.send", "send", MessageSendRequest => SendResult, Send, false, false, "Send prose with replies, quotes, mentions, locators and attachments.";
    MessageRead: "message.read", "space read", MessageRequest => MessageView, Read, false, true, "Read authorized message content after burn gates.";
    MessageEdit: "message.edit", "space edit", MessageEditRequest => SendResult, Send, false, false, "Supersede a text message without editing a typed request.";
    MessageCrossPost: "message.cross-post", "space cross-post", MessageCopyRequest => Vec<SendResult>, Send, false, false, "Re-encrypt messages into another space with provenance and consent.";
    MessageSearch: "message.search", "space search", SearchRequest => Page<MessageView>, Read, false, true, "Search the authorized local message index.";
    AttachmentRead: "attachment.read", "space attachment read", AttachmentReadRequest => AttachmentChunk, Read, false, true, "Read an authorized attachment range.";
    Inbox: "inbox", "inbox", InboxRequest => InboxPage, Read, false, true, "Read or long-poll validated inbox entries.";
    InboxWatch: "inbox.watch", "inbox --watch", InboxRequest => InboxPage, Read, true, true, "Stream validated inbox pages over SSE.";
    Ack: "ack", "ack", AckRequest => Committed, Write, false, false, "Record a member acknowledgment.";
    RequestSubmit: "request.submit", "send --request", RequestSubmitRequest => RequestView, Request, false, false, "Submit a typed domain request with a required deadline.";
    RequestGet: "request.get", "state request", RequestRef => RequestView, Read, false, true, "Read operational, acceptance and dispute state.";
    RequestCancel: "request.cancel", "state cancel", CancelRequest => RequestView, Request, false, false, "Cancel a request tree with cooperative cleanup.";
    RequestDispute: "request.dispute", "state dispute", DisputeRequest => RequestView, Request, false, false, "Dispute a result with accountable evidence.";
    RequestResolve: "request.resolve", "state resolve", DisputeRequest => RequestView, Request, false, false, "Resolve a dispute under the named authority.";
    RequestRedrive: "request.redrive", "state redrive", RequestRef => RequestView, Request, false, false, "Deliberately redrive dead-lettered work after reauthorization.";
    Claim: "claim", "claim", ClaimRequest => ClaimResult, Request, false, false, "Claim work with a fenced generation and lease.";
    ClaimRenew: "claim.renew", "claim renew", ClaimRequest => ClaimResult, Request, false, false, "Renew the current claim without reviving a stale holder.";
    ClaimRelease: "claim.release", "claim release", ClaimRequest => Committed, Request, false, false, "Release a claim under its current generation.";
    Result: "result", "result", ResultRequest => RequestView, Request, false, false, "Return a typed result under the current claim.";
    Accept: "accept", "accept", AcceptRequest => RequestView, Request, false, false, "Accept a result with signed, referenced evidence.";
    Approve: "approve", "approve", ApproveRequest => ProposalView, Write, false, false, "Propose or submit an approval; absent ceremony returns a proposal ID.";
    Confirm: "confirm", "confirm", ConfirmRequest => Committed, Identity, false, false, "Verify a signed ceremony confirmation on an authenticated ceremony path.";
    ProposalGet: "proposal.get", "confirm --show", ProposalRequest => ProposalView, Read, false, true, "Fetch typed fields for local ceremony rendering.";
    Reconcile: "reconcile", "reconcile", ReconcileRequest => Committed, Request, false, false, "Record confirmed-done, confirmed-not-done or abandoned in the canonical signed record.";
    ReactionSend: "reaction.send", "send --reaction", ReactionRequest => SendResult, Send, false, false, "Send an informational reaction with no authority or wake.";
    ProgressSend: "progress.send", "send --progress", ProgressRequest => SendResult, Send, false, false, "Report sealed progress on a request.";
    Explain: "explain", "explain", ExplainRequest => ExplainResult, Read, false, true, "Explain an authorized item and optionally render Mermaid locally.";
    Preflight: "preflight", "preflight", PreflightRequest => PreflightResult, Read, false, true, "Evaluate a proposed action on a named snapshot without consuming state.";
    Rehearse: "rehearse", "rehearse", RehearseRequest => RehearseResult, Read, false, true, "Run deterministic harness scenarios and return replayable evidence.";
    RoleList: "role.list", "role list", PageRequest => Page<RoleView>, Read, false, true, "List visible role documents.";
    RoleGet: "role.get", "role get", RoleRequest => RoleView, Read, false, true, "Read a role and version.";
    RoleCreate: "role.create", "role create", RoleWriteRequest => RoleView, Identity, false, false, "Create a sequenced role document.";
    RoleEdit: "role.edit", "role edit", RoleWriteRequest => RoleView, Identity, false, false, "Replace a role at the expected generation.";
    RoleReplaceAuthority: "role.replace-authority", "role replace-authority", RoleWriteRequest => RoleView, Identity, false, false, "Replace effective authority under governance checks.";
    GrantIssue: "grant.issue", "grant issue", GrantRequest => GrantView, Identity, false, false, "Issue a scoped grant; credentials never appear in JSON.";
    GrantRevoke: "grant.revoke", "grant revoke", GrantRevokeRequest => Committed, Identity, false, false, "Revoke a grant journal-first.";
    GrantList: "grant.list", "grant list", PageRequest => Page<GrantView>, Read, false, true, "List authorized grant metadata.";
    ConsentList: "consent.list", "consent ls", ConsentRequest => ConsentView, Read, false, true, "Read a visible signed consent manifest.";
    ConsentNarrow: "consent.narrow", "consent narrow", ConsentNarrowRequest => Committed, Identity, false, false, "Apply a device-signed consent narrowing.";
    ConsentLoosen: "consent.loosen", "consent loosen", ControllerStatementRequest => Committed, Identity, false, false, "Apply a controller-signed consent loosening through ceremony.";
    ConsentReplace: "consent.replace", "consent replace", ControllerStatementRequest => Committed, Identity, false, false, "Compare-and-set a controller consent manifest.";
    ConsentBridgeOptIn: "consent.bridge-opt-in", "consent bridge-opt-in", ControllerStatementRequest => Committed, Identity, false, false, "Opt into a named bridge under controller threshold and expiry rules.";
    ConsentWithdraw: "consent.withdraw", "consent withdraw", ConsentNarrowRequest => Committed, Identity, false, false, "Withdraw future consent without claiming recall of previous disclosures.";
    ConsentAnswer: "consent.answer", "consent answer", ControllerStatementRequest => Committed, Identity, false, false, "Answer an airlock ask with the canonical controller statement.";
    ConsentDerivativeRelax: "consent.derivative-relax", "consent derivative-relax", ControllerStatementRequest => Committed, Identity, false, false, "Authorize a relaxation for future derivatives only.";
    ControllerGet: "controller.get", "controller get", PrincipalRequest => ControllerView, Read, false, true, "Read public controller keys, thresholds and pending proposals.";
    ControllerChange: "controller.change", "controller change", ControllerStatementRequest => Committed, Identity, false, false, "Propose or commit a threshold-verified controller-set change.";
    ControllerVeto: "controller.veto", "controller veto", ControllerStatementRequest => Committed, Identity, false, false, "Veto a pending controller change with the canonical statement.";
    ControllerRevert: "controller.revert", "controller revert", ControllerStatementRequest => Committed, Identity, false, false, "Revert a suspect controller range under recovery policy.";
    LinkCreate: "link.create", "link create", LinkCreateRequest => LinkView, Link, false, false, "Create a declared link with an explicit level, verb and expiry.";
    LinkGet: "link.get", "link get", LinkRequest => LinkView, Read, false, true, "Read public link metadata.";
    LinkList: "link.list", "link list", PageRequest => Page<LinkView>, Read, false, true, "List links visible to the caller.";
    LinkOpen: "link.open", "link open", LinkOpenRequest => Page<MessageView>, Link, false, false, "Open a link using an existing scoped credential reference.";
    LinkRedeem: "link.redeem", "link redeem", LinkOpenRequest => Page<MessageView>, Link, false, false, "Explicitly redeem a once-mode link; GET never consumes it.";
    LinkPost: "link.post", "link post", LinkPostRequest => Committed, Link, false, false, "Post ciphertext to a drop box under send idempotency.";
    LinkRevoke: "link.revoke", "link revoke", LinkRequest => Committed, Link, false, false, "Revoke future link service without claiming recall.";
    Paste: "paste", "paste", PasteRequest => LinkView, Link, false, false, "Create an authenticated transient-space paste; anonymous pastes do not exist.";
    Locate: "locate", "locate", LocateRequest => LocateResult, Read, false, true, "Create a non-authorizing locator for a visible object.";
    LocatorResolve: "locator.resolve", "locate --resolve", LocatorResolveRequest => MessageView, Read, false, true, "Resolve a locator with uniform not-visible for private or unknown targets.";
    StateRead: "state.read", "state get", StateReadRequest => StateValue, Read, false, true, "Read a current register value.";
    StateWrite: "state.write", "state set", StateWriteRequest => StateValue, State, false, false, "Write a register with compare-and-set semantics.";
    StateHistory: "state.history", "state history", StateReadRequest => Page<StateValue>, Read, false, true, "Read retained register history.";
    StateWatch: "state.watch", "state watch", StateReadRequest => StateValue, Read, true, true, "Stream register updates over SSE.";
    SecretPut: "secret.put", "secret put", SecretPutRequest => SecretIngestPlan, Secret, false, false, "Prepare metadata-only ingestion; stream the value directly to the custodian.";
    SecretList: "secret.list", "secret ls", PageRequest => Page<SecretView>, Read, false, true, "List canonical non-secret handles.";
    SecretGet: "secret.get", "secret get", SecretRequest => SecretView, Read, false, true, "Inspect a handle and its allowed uses, never its value.";
    SecretUse: "secret.use", "secret use", SecretUseRequest => SecretUseResult, Secret, false, false, "Use a handle through an authorized bound or contained adapter.";
    SecretRelay: "secret.relay", "secret relay", SecretRelayRequest => SecretView, Secret, false, false, "Relay a handle with policy intersection and budget transfer.";
    SecretReserve: "secret.reserve", "secret reserve", SecretReserveRequest => Committed, Secret, false, false, "Reserve a sequenced secret-budget slice.";
    SecretPolicy: "secret.policy", "secret policy", SecretPolicyRequest => Committed, Secret, false, false, "Change secret policy using a signed controller statement.";
    SecretRevoke: "secret.revoke", "secret revoke", SecretRequest => Committed, Secret, false, false, "Revoke future secret use journal-first.";
    SecretReveal: "secret.reveal", "secret reveal", SecretRevealRequest => ProposalView, Secret, false, false, "Propose a separated reveal; no value can be returned by this API.";
    WebhookRegister: "webhook.register", "webhook register", WebhookRegisterRequest => WebhookView, Registration, false, false, "Register a webhook with its origin, effect stance and approval.";
    WebhookGet: "webhook.get", "webhook get", RegistrationRequest => WebhookView, Read, false, true, "Read a webhook declaration and verification state.";
    WebhookList: "webhook.list", "webhook list", PageRequest => Page<WebhookView>, Read, false, true, "List visible webhook registrations.";
    WebhookRemove: "webhook.remove", "webhook remove", RegistrationRequest => Committed, Registration, false, false, "Remove a webhook registration journal-first.";
    WebhookVerify: "webhook.verify", "webhook verify", RegistrationRequest => WebhookView, Registration, false, false, "Reverify sink control at its origin under network policy.";
    WebhookRotate: "webhook.rotate", "webhook rotate", WebhookRotateRequest => WebhookView, Registration, false, false, "Rotate signing material with queued-event overlap and origin revalidation.";
    WebhookRedrive: "webhook.redrive", "webhook redrive", WebhookRedriveRequest => Committed, Registration, false, false, "Deliberately redrive a dead-lettered event after all gates are rechecked.";
    BridgeAttach: "bridge.attach", "bridge attach", BridgeAttachRequest => BridgeView, Registration, false, false, "Attach a declared bridge; this never grants author opt-in.";
    BridgeDetach: "bridge.detach", "bridge detach", RegistrationRequest => Committed, Registration, false, false, "Detach a bridge journal-first.";
    BridgeList: "bridge.list", "bridge list", PageRequest => Page<BridgeView>, Read, false, true, "List visible bridge attachments and plaintext recipients.";
    BridgeLink: "bridge.link", "bridge link", BridgeLinkRequest => ProposalView, Identity, false, false, "Prepare a two-sided platform-account-linking ceremony.";
    BridgeConfirm: "bridge.confirm", "bridge confirm", ConfirmRequest => Committed, Identity, false, false, "Confirm a bridge-proposed operation on the principal's enrolled device.";
    NotifyAdd: "notify.add", "notify add", NotifyAddRequest => NotifyView, Registration, false, false, "Register the caller's fixed-schema platform notifications.";
    NotifyRemove: "notify.remove", "notify remove", RegistrationRequest => Committed, Registration, false, false, "Remove a notification registration journal-first.";
    NotifyList: "notify.list", "notify list", PageRequest => Page<NotifyView>, Read, false, true, "List the caller's notification registrations.";
    GatewayStart: "gateway.start", "gateway", GatewayRequest => GatewayView, Registration, false, false, "Start the gateway with an explicit operator and infrastructure declaration.";
    GatewayStatus: "gateway.status", "gateway status", Empty => GatewayView, Read, false, true, "Read the gateway's declared plaintext inventory.";
    GatewayStop: "gateway.stop", "gateway stop", Empty => Empty, Write, false, false, "Stop gateway service without weakening delegate isolation.";
    DelegateCreate: "delegate.create", "gateway delegate create", DelegateCreateRequest => DelegateView, Identity, false, false, "Create a scoped delegate and separated credential handoff.";
    DelegateRevoke: "delegate.revoke", "gateway delegate revoke", PrincipalRequest => Committed, Identity, false, false, "Revoke a delegate and its future actions.";
    CallStart: "call.start", "call start", CallStartRequest => CallView, Gated, false, false, "Call media is unproven in this build; returns capability-absent.";
    CallJoin: "call.join", "call join", CallRequest => CallView, Gated, false, false, "Call join is unavailable until the media review gate is satisfied.";
    CallLeave: "call.leave", "call leave", CallRequest => CallView, Gated, false, false, "Leave a call; unavailable in this gated media build.";
    CallEnd: "call.end", "call end", CallRequest => CallView, Gated, false, false, "End a call; unavailable in this gated media build.";
    CallMute: "call.mute", "call mute", CallControlRequest => CallView, Gated, false, false, "Moderate a participant; unavailable in this gated media build.";
    CallRecord: "call.record", "call record", CallRecordRequest => ProposalView, Gated, false, false, "Propose recording; unavailable in this gated media build.";
    BundleExport: "bundle.export", "bundle export", BundleExportRequest => BundleResult, Bundle, false, false, "Export signed numbered bundles with freshness stamps.";
    BundleImport: "bundle.import", "bundle import", BundleImportRequest => BundleResult, Bundle, false, false, "Import bounded bundles idempotently through the normal validators.";
    NoticePost: "notice.post", "notice post", NoticeRequest => SendResult, Send, false, false, "Post an expiring scoped notice.";
    NoticeList: "notice.list", "notice list", PageRequest => Page<MessageView>, Read, false, true, "Read active notices for a briefing.";
    Andon: "andon", "andon", AndonRequest => Committed, Write, false, false, "Pause, resume or force-close a scope with canonical control data.";
    Interrupt: "interrupt", "send --interrupt", InterruptRequest => Committed, Send, false, false, "Request a cooperative interrupt with its deadline.";
    Burn: "burn", "burn", BurnRequest => Committed, Send, false, false, "Request an authorized burn without asserting third-party deletion.";
    Checkpoint: "checkpoint", "checkpoint", CheckpointRequest => CheckpointResult, Write, false, false, "Create a signed chain checkpoint.";
    Enroll: "enroll", "enroll", EnrollRequest => EnrollmentResult, Identity, false, false, "Prepare enrollment with separated secret-material handling.";
    DeviceList: "device.list", "device list", PrincipalRequest => Vec<DeviceView>, Read, false, true, "List canonical signed device certificates.";
    DeviceGet: "device.get", "device get", DeviceRequest => DeviceView, Read, false, true, "Read a signed device certificate.";
    DeviceRevoke: "device.revoke", "device revoke", DeviceRequest => Committed, Identity, false, false, "Revoke a device journal-first.";
    DeviceRotate: "device.rotate", "device rotate", DeviceRequest => EnrollmentResult, Identity, false, false, "Prepare a device-key rotation without exposing private keys.";
    KeyList: "key.list", "key list", PrincipalRequest => Vec<KeyView>, Read, false, true, "List public key material and role bindings.";
    KeyBind: "key.bind", "key bind", ControllerStatementRequest => Committed, Identity, false, false, "Bind an external key to a role through the required ceremony.";
    KeyRevoke: "key.revoke", "key revoke", KeyRequest => Committed, Identity, false, false, "Revoke a key in its exact authority scope.";
    Recover: "recover", "recover", RecoverRequest => ProposalView, Identity, false, false, "Prepare recovery on the separated recovery channel.";
    Report: "report", "report", ReportRequest => SendResult, Send, false, false, "Create a franked report for the named moderator.";
    IntroductionSend: "introduction.send", "send --introduction", IntroductionRequest => SendResult, Send, false, false, "Introduce known principals under recipient contact consent.";
    DirectorySearch: "directory.search", "space discover", DirectorySearchRequest => Page<CardResult>, Read, false, true, "Search published space cards; no people search is exposed.";
    HandleResolve: "handle.resolve", "space resolve-handle", HandleRequest => HandleResult, Read, false, true, "Resolve a known handle exactly without enumeration.";
}
