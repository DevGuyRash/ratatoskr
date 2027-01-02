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
                F::VerificationStale,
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
                // The generation, the custodian's key or its verifiers changed meanwhile.
                F::EpochStale,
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
    pub schema_revision: u32,
    pub description: &'static str,
    pub streaming: bool,
    profile: Profile,
    request: fn(&mut SchemaGenerator) -> Schema,
    response: fn(&mut SchemaGenerator) -> Schema,
    decode: fn(&[u8]) -> serde_json::Result<Request>,
    check_response: fn(&[u8]) -> Result<(), ApiError>,
}
impl OperationSpec {
    /// The MCP name is also the dispatch key; surfaces must not guess its inverse.
    pub fn mcp_name(&self) -> String {
        self.id.as_str().replace(['.', '-'], "_")
    }
    /// Per-operation semantic revision. Tier-0 registration is an integration obligation.
    pub fn schema_id(&self) -> CapabilityId {
        format!("cli.json.{}/{}", self.id.as_str(), self.schema_revision)
            .parse()
            .expect("static schema capability id")
    }
    pub fn path(&self) -> String {
        format!("/v1/operations/{}", self.id.as_str())
    }
    pub fn read_only(&self) -> bool {
        (matches!(self.profile, Profile::Read) || self.id == OperationId::StateResult)
            && !self.allows(&Outcome::ViewConsumedUnconfirmed)
            && self.id != OperationId::Rehearse
    }
    pub fn outcomes(&self) -> Vec<F> {
        let mut result = self.profile.outcomes();
        use OperationId::*;
        match self.id {
            Join | RequestSubmit => result.push(F::TargetMismatch),
            LinkCreate => result.push(F::DurablyQueued),
            ThreadCreate | SpaceCreate | TemplateApply => {
                result.push(F::BurnConflictsRetentionFloor)
            }
            // It takes the checks of the action it previews, and refuses with that action's reason.
            Preflight => {
                result.extend(Profile::Request.outcomes());
                result.extend([F::TargetBurned, F::DecryptFailed]);
            }
            MessageRead | AttachmentRead | Inbox | InboxWatch | MessageSearch | LocatorResolve
            | LinkOpen | LinkRedeem | NoticeList | MessageLineage | MentionResults => {
                result.extend([
                    F::TargetBurned,
                    F::BurnedBeforeDelivery,
                    F::ViewConsumedUnconfirmed,
                    F::DecryptFailed,
                ]);
            }
            SpaceInventory | DisclosureDetail | Evidence | Explain | SecurityAnswer => {
                result.extend([F::SignatureInvalid, F::DecryptFailed])
            }
            SpaceSearch => result.extend([F::SignatureInvalid, F::HeaderMismatch]),
            // A provider's call reserves its maximum against the ledger the caller names (§14.3).
            SecretUse => result.extend([
                F::DecryptFailed,
                F::DeclinedByExecutor,
                F::BudgetDenied,
                F::BudgetUnboundable,
            ]),
            // What gives a secret away is a message that ends with it, so the space must let it end then.
            SecretPut => result.push(F::BurnConflictsRetentionFloor),
            SecretRelay => result.extend([F::DecryptFailed, F::BurnConflictsRetentionFloor]),
            // A custodian that is changing its verifiers answers none of these.
            SecretList => result.extend([F::EpochStale, F::SignatureInvalid]),
            CustodianGet => result.push(F::SignatureInvalid),
            SecretGet => result.extend([
                F::EpochStale,
                // Of one that is over here, or was given and refused here: with that reason (§7.11).
                F::SecretUseDenied { reason: None },
                F::DeclinedByRecipientPolicy,
                F::UnsupportedForRecipient,
                F::SecretBudgetUnreachable,
                F::TwinNotDistinct,
                F::TwinNotIndependent,
                F::SignatureInvalid,
                F::DecryptFailed,
            ]),
            // It seals again what was never opened here, and a remote custodian can withhold its class.
            CustodianRotate => {
                result.extend([F::EpochStale, F::DecryptFailed, F::UnsupportedForRecipient])
            }
            // It activates or reveals a secret, and refuses with that secret's reason.
            Confirm => {
                result.extend(Profile::Secret.outcomes());
                result.push(F::BurnConflictsRetentionFloor);
            }
            // The tool's use of a secret is a request that this endpoint's own rules can decline.
            Run => result.push(F::DeclinedByExecutor),
            // The message it forwards can be gone, before it came too, or another than the one named.
            // The one it sends ends with the secret, as with `secret.put`.
            SecretForward => result.extend([
                F::BurnConflictsRetentionFloor,
                F::TargetBurned,
                F::BurnedBeforeDelivery,
                F::NotVisible,
                F::TargetMismatch,
            ]),
            // A contact's keys come from a verified lookup in its organization's log.
            KeyList | TemplateGet => result.push(F::SignatureInvalid),
            // What the log or a card says about the name can fail its proof.
            HandleResolve => result.extend([F::HandleRetired, F::SignatureInvalid]),
            // The request to decide on is itself a message that can burn before it is read.
            ApprovalAsk | ApprovalDecide => result.extend([
                F::TargetBurned,
                F::NotVisible,
                F::DecryptFailed,
                F::TargetMismatch,
                F::CasConflict,
            ]),
            ApprovalStatus | ApprovalReject | ApprovalPropose => {
                result.extend([F::TargetBurned, F::NotVisible, F::DecryptFailed])
            }
            // Every gate of the first attempt decides again, the message's burn among them.
            WebhookRedrive => result.extend([
                F::TargetBurned,
                F::NotVisible,
                F::PolicyInputStale,
                F::PolicyStaleSyncRequired,
            ]),
            _ => {}
        }
        if matches!(
            self.id,
            Ack | LocatorRotate
                | EgressPublish
                | EgressRefresh
                | AdmissionReattest
                | ThreadCreate
                | StateWrite
                | StateResult
                | Andon
                | Interrupt
                | RoleCreate
                | RoleEdit
                | RoleReplaceAuthority
                | AuthoritySet
                | GrantIssue
                | GrantRevoke
                | JoinApprove
                | ConsentNarrow
                | ConsentWithdraw
                | ConsentLoosen
                | ConsentReplace
                | ConsentBridgeOptIn
                | ConsentAnswer
                | ConsentDerivativeRelax
                | ControllerChange
                | ControllerVeto
                | ControllerRevert
                | IdentityVeto
                | Confirm
                | SpaceClose
                | SpaceInviteWithdraw
                | ReportDeclare
                | SecretPut
                | SecretRelay
                | SecretReveal
                | SecretBackup
                | SecretRevoke
                | DeviceRevoke
        ) {
            result.push(F::DurablyQueued);
        }
        if matches!(
            self.id,
            MessageSend | MessageEdit | DefectReport | Preflight
        ) {
            // A caller retry key may name only one intent in the SDK's durable outbox.
            result.push(F::CasConflict);
        }
        if matches!(
            self.id,
            WebhookRegister | WebhookVerify | WebhookRotate | ConfigSet
        ) {
            result.push(F::CasConflict);
        }
        if matches!(self.id, MessageEdit | Result) {
            result.extend([F::TargetBurned, F::NotVisible]);
        }
        if self.id == MessageSend {
            // A stored attachment is copied only through its source's read, burn and STREAM
            // authentication gates (§7.9).
            result.extend([F::TargetBurned, F::NotVisible, F::DecryptFailed]);
        }
        if matches!(self.id, BackupRestore | BackupManage) {
            // The backup lapsed, or the key does not open it.
            result.extend([F::TargetBurned, F::DecryptFailed]);
        }
        if self.id == BackupCreate {
            result.extend([F::TargetBurned, F::NotVisible]);
        }
        if self.id == IntroductionSend {
            result.push(F::NotVisible);
        }
        if matches!(self.id, SpaceSuccession | SpaceRecover) {
            result.extend([F::DependencyMissing, F::HeaderMismatch]);
        }
        if self.id == SecurityAnswer {
            // The S1 answer checks the source message and the envelope's current standing
            // through the same gates as secret.forward (§7.11, §20).
            result.extend([
                F::TargetBurned,
                F::BurnedBeforeDelivery,
                F::UnsupportedForRecipient,
                F::SecretUseDenied { reason: None },
            ]);
        }
        if self.id == SpaceRecover {
            // A recovered membership commit and its Welcome go through MLS.
            result.extend([F::DecryptFailed, F::EpochStale]);
        }
        if self.id == AttachmentRead {
            // Its files stand still while a space goes to another server (§18.4).
            result.extend([F::HeaderMismatch, F::Fenced]);
        }
        if matches!(
            self.id,
            SpaceFork
                | MessageCrossPost
                | MessageReshare
                | MessageDerived
                | Summarize
                | BudgetApply
        ) {
            // The same source read/burn guards run before preparing any managed copy (§6.6, §8.8).
            result.extend([F::TargetBurned, F::NotVisible, F::TargetMismatch]);
        }
        if self.id == SpaceRecover {
            // The recipient custodian needs every spend-register entry up to the agreed cut.
            result.extend([F::TargetBurned, F::SecretBudgetUnreachable]);
        }
        if matches!(self.id, ReportRead | ReportPreserve) {
            result.extend([F::TargetBurned, F::NotVisible, F::DecryptFailed]);
        }
        if matches!(self.id, SecretPut | Confirm | Run) {
            result.push(F::DecryptFailed);
        }
        // Exchanges and backups use the same effect runner and target checks.
        if matches!(self.id, SecretPut | Confirm | SecretBackup) {
            result.extend([F::TargetBurned, F::TargetMismatch, F::BudgetDenied]);
        }
        if self.id == Run {
            // A provider adapter's call reserves its maximum against the run's ledger (§14.3).
            result.extend([F::BudgetDenied, F::BudgetUnboundable]);
        }
        // §19. These operations can require a new position in a restored space,
        // including a shared view claim during a read.
        if matches!(
            self.id,
            Burn | MessageRead
                | MessageModerate
                | QuorumArrange
                | RequestForceClose
                | Floor
                | LinkCreate
                | Paste
                | WebhookRegister
                | BridgeAttach
                | NotifyAdd
        ) {
            result.push(F::BrokerRecordRegressed);
        }
        if matches!(self.id, StateWrite | StateResult) {
            result.push(F::EpochStale);
        }
        if matches!(
            self.id,
            SpaceUpdate
                | SpacePolicySetThreshold
                | SpaceRemove
                | SpaceAutoAdmit
                | DirectoryList
                | DirectoryEdit
                | DirectoryUnlist
        ) {
            // Another member's commit was sequenced before this one.
            result.push(F::EpochStale);
        }
        if matches!(
            self.id,
            CallStart
                | CallJoin
                | CallLeave
                | CallEnd
                | CallMute
                | CallRecord
                | CallAudioWrite
                | CallAudioRead
                | CallVideoWrite
                | CallVideoRead
                | CallSpeechRead
        ) {
            // A call is named by its announcement, which another start can supersede, and a
            // join can race an MLS commit that changes the key epoch.
            result.extend([F::NotVisible, F::TargetMismatch, F::EpochStale]);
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
    /// Locate the typed decoder's error in the original JSON. Never include
    /// its full error message, which may contain private argument values.
    pub fn invalid_argument_path(&self, bytes: &[u8]) -> Option<String> {
        use serde_json::value::RawValue;
        bounded(bytes).ok()?;
        let error = (self.decode)(bytes).err()?;
        let mut at = error.column().checked_sub(1)?;
        for line in bytes
            .split_inclusive(|c| *c == b'\n')
            .take(error.line().checked_sub(1)?)
        {
            at += line.len();
        }
        let message = error.to_string();
        // serde_json closes the map before assigning a position to a
        // custom field error. A missing field belongs to the map itself.
        if !message.starts_with("missing field `") && matches!(bytes.get(at), Some(b'}' | b']')) {
            at = at.checked_sub(1)?;
        }
        while bytes.get(at)?.is_ascii_whitespace() {
            at = at.checked_sub(1)?;
        }
        // Preserve source order and duplicate keys. A map would discard the
        // first occurrence even when that is where decoding stopped.
        struct Fields;
        impl<'de> serde::de::Visitor<'de> for Fields {
            type Value = Vec<(String, &'de RawValue)>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut fields = Vec::new();
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(fields)
            }
        }
        let mut node: &RawValue = serde_json::from_slice(bytes).ok()?;
        // The first value ending past the error contains it or belongs to
        // the rejected key. RawValue borrows its exact span from the input.
        let past = |child: &RawValue| {
            let start = child.get().as_ptr() as usize - bytes.as_ptr() as usize;
            start + child.get().len() > at
        };
        let mut path = String::new();
        let mut push = |name: &str| {
            path.push('/');
            path.push_str(&name.replace('~', "~0").replace('/', "~1"));
        };
        loop {
            let next = match node.get().as_bytes().first()? {
                b'{' => serde::Deserializer::deserialize_map(
                    &mut serde_json::Deserializer::from_str(node.get()),
                    Fields,
                )
                .ok()?
                .into_iter()
                .find(|(_, child)| past(child)),
                b'[' => serde_json::from_str::<Vec<&RawValue>>(node.get())
                    .ok()?
                    .into_iter()
                    .enumerate()
                    .find(|(_, child)| past(child))
                    .map(|(i, v)| (i.to_string(), v)),
                _ => None,
            };
            let Some((name, child)) = next else { break };
            push(&name);
            if child.get().as_ptr() as usize > bytes.as_ptr() as usize + at {
                break;
            }
            node = child;
        }
        if let Some((name, _)) = message
            .strip_prefix("missing field `")
            .and_then(|s| s.split_once('`'))
        {
            push(name);
        }
        (!path.is_empty()).then_some(path)
    }

    pub fn response_schema(&self) -> Value {
        self.standalone(true)
    }
    fn standalone(&self, response: bool) -> Value {
        let mut g = schemars::generate::SchemaSettings::draft2020_12()
            .with_transform(crate::schema::bound_integers)
            .into_generator();
        let body = if response {
            self.response_in(&mut g)
        } else {
            (self.request)(&mut g)
        };
        let mut root = serde_json::to_value(body).expect("schema is JSON");
        let definitions = g.take_definitions(true);
        if !response
            && let Some(name) = root
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.strip_prefix("#/$defs/"))
        {
            root = definitions[name].clone();
        }
        root["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
        root["$id"] = json!(format!(
            "urn:ratatoskr:{}:{}",
            self.schema_id(),
            if response { "response" } else { "request" }
        ));
        root["$defs"] = json!(definitions);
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
        crate::exact_numbers(bytes)?;
        (self.decode)(bytes).or_else(|_| {
            if let Ok(arguments) = decode::<Value>(bytes) {
                self.check_bounds(&arguments)?;
            }
            Err(ApiError::new(ErrorKind::InvalidInput))
        })
    }
    /// Preserve exact bound outcomes when DTO deserialization rejects a request.
    fn check_bounds(&self, arguments: &Value) -> Result<(), ApiError> {
        if self.id == OperationId::BundleImport
            && let Some(uploads) = arguments.get("uploads").and_then(Value::as_array)
            && !(1..=rtk_types::defaults::BUNDLE_MAX_QR_PARTS as usize).contains(&uploads.len())
        {
            return Err(ApiError::new(ErrorKind::BoundViolated(
                rtk_types::Param::BundleMaxQrParts,
            )));
        }
        let policy = match self.id {
            OperationId::SecretPut => &arguments["metadata"]["policy"],
            OperationId::SecretRelay => &arguments["relay"]["narrowing"],
            OperationId::Preflight if arguments["action"]["operation"] == "secret.put" => {
                &arguments["action"]["arguments"]["metadata"]["policy"]
            }
            _ => return Ok(()),
        };
        if policy
            .get("q_l")
            .and_then(Value::as_u64)
            .is_some_and(|bits| bits > u64::from(rtk_types::defaults::Q_L_CAP_BITS))
        {
            return Err(ApiError::new(ErrorKind::BoundViolated(
                rtk_types::Param::QL,
            )));
        }
        Ok(())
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
/// Require a JSON object before invoking the typed decoder. Keep the original bytes so
/// it can reject duplicate fields that a round trip through a JSON map would discard.
pub(crate) fn object_json<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Box<serde_json::value::RawValue>, D::Error> {
    let json = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
    if !json.get().trim_start().starts_with('{') {
        return Err(serde::de::Error::custom("expected a JSON object"));
    }
    Ok(json)
}

// Keep arguments as JSON so serde's buffered enum decoder cannot admit numeric tags.
// RawValue also preserves duplicate fields for the operation's decoder to reject.
#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct RequestEnvelope {
    #[serde(deserialize_with = "operation_name")]
    pub operation: OperationId,
    pub arguments: Box<serde_json::value::RawValue>,
}

fn operation_name<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<OperationId, D::Error> {
    String::deserialize(deserializer)?
        .parse()
        .map_err(serde::de::Error::custom)
}

impl<'de> Deserialize<'de> for RequestEnvelope {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let json = crate::registry::object_json(deserializer)?;
        Self::deserialize(&mut serde_json::Deserializer::from_str(json.get()))
            .map_err(serde::de::Error::custom)
    }
}

impl RequestEnvelope {
    fn decode(self) -> Result<Request, ApiError> {
        self.operation
            .spec()
            .decode_request(self.arguments.get().as_bytes())
    }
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
    ($( $name:ident: $id:literal, $revision:literal, $req:ty => $res:ty, $profile:ident, $stream:tt, $description:literal; )+) => {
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
        #[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
        #[serde(tag = "operation", content = "arguments", deny_unknown_fields)]
        pub enum Request { $(#[serde(rename = $id)] $name($req),)+ }
        impl<'de> Deserialize<'de> for Request {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                <RequestEnvelope as Deserialize>::deserialize(deserializer)?.decode().map_err(serde::de::Error::custom)
            }
        }
        impl Request {
            pub fn operation(&self) -> OperationId { match self { $(Self::$name(_) => OperationId::$name,)+ } }
            pub fn from_json(bytes: &[u8]) -> Result<Self,ApiError> {
                decode::<RequestEnvelope>(bytes)?.decode()
            }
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
            id: OperationId::$name, schema_revision: $revision, description: $description,
            streaming: $stream, profile: Profile::$profile,
            request: |g| g.subschema_for::<$req>(), response: |g| g.subschema_for::<Response<$res>>(),
            decode: |b| serde_json::from_slice::<$req>(b).map(Request::$name),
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
    ExtAuthorize: "ext.authorize", 1, ExtensionAuthorizeRequest => Committed, Identity, false, "Sequence a space creator's extension grant and operation rights for a member, keeping the member's other authority.";
    ExtInstall: "ext.install", 1, ExtensionInstallRequest => ExtensionInstallation, Registration, false, "Start an operator-provisioned extension for this endpoint, declared as a plaintext recipient before it can receive anything; installing grants no capability.";
    ExtGrant: "ext.grant", 4, ExtensionGrantRequest => ExtensionGrantView, Request, false, "Send one signed grant of a single extension capability, bound to an instance generation, space, principal and operation. With network access, the request’s audience (all thread subscribers if the request names nobody) can read the address and content of outgoing calls saved for retry while the outcome is open. These can contain more than the request.";
    ExtInvoke: "ext.invoke", 3, ExtensionInvokeRequest => ExtensionInvocation, Request, false, "Execute a held extension request in the isolated extension process under separately verified grants. `answer_unavailable` says that its call took effect and that what the call returned is not known here.";
    ExtSwap: "ext.swap", 2, ExtensionSwapRequest => ExtensionSwap, Registration, false, "Hot-swap an extension to another provisioned module: quiesce, revoke, migrate, then activate or roll back under a fresh generation.";
    ExtRemove: "ext.remove", 2, ExtensionRemoveRequest => ExtensionRemoval, Registration, false, "Stop an extension in a space and take back what it declared; its module stays in the operator's catalog. Names the calls left open, which another device with the extension may still finish.";
    SpaceInventory: "space.inventory", 1, SpaceRequest => SpaceInventoryResult, Read, false, "Read the certified roster, signed plaintext declarations, immutable label history and exported objects.";
    SpaceLabelsSet: "space.labels.set", 1, LabelPolicyRequest => Committed, Identity, false, "Sequence admission and approved-destination policy before it affects labels or admissions.";
    EgressPrepareJoin: "egress.prepare_join", 1, EgressPublishRequest => Empty, Write, false, "Prepare the member declaration carried by a signed join offer, before approved-destination admission.";
    EgressPublish: "egress.publish", 1, EgressPublishRequest => Committed, Write, false, "Sign and sequence the local member's complete plaintext declaration before using new destinations.";
    EgressRefresh: "egress.refresh", 1, EgressRefreshRequest => EgressRefreshResult, Write, false, "Declare anew where the content of a space goes from this device, from what runs here. State the providers of the models that read here in models. This device renews the declaration by itself afterwards.";
    EgressAcknowledge: "egress.acknowledge", 1, SpaceRequest => ProposalView, Identity, false, "Prepare the exact sequenced destination growth for a separated confirmation.";
    AdmissionReattest: "admission.reattest", 1, AdmissionReattestRequest => Committed, Identity, false, "Record an inviter's signed out-of-band re-attestation; historical ranges remain immutable.";
    DisclosureDetail: "disclosure.detail", 1, DisclosureDetailRequest => DisclosureDetailResult, Read, false, "Read authorized sink detail while its per-entry data key remains live.";
    ConfigGet: "config.get", 1, Empty => ConfigResult, Read, false, "Read the persisted handle-only daemon configuration as canonical TOML.";
    ConfigSet: "config.set", 1, ConfigDocument => ConfigResult, Identity, false, "Validate and atomically replace handle-only daemon configuration; changed process settings require restart.";
    Evidence: "evidence", 5, Empty => EvidenceResult, Read, false, "Read the exact build and configuration evidence manifest, including uncovered combinations.";
    SpacePolicySetEnvelope: "space.policy.set_envelope", 2, EnvelopeRequest => Committed, Identity, false, "Sequence retention, burn, reporting and auditor policy. Preview existing_messages before confirming an irreversible time limit on existing messages. Compaction leaves deleted headers in the authority journal.";
    SpacePolicySetPadding: "space.policy.set_padding", 1, PaddingRequest => Committed, Identity, false, "Choose the size buckets that messages and attachments of a space are padded to.";
    SpaceLegalHoldApply: "space.legal_hold.apply", 2, LegalHoldRequest => Committed, Identity, false, "Raise the retention floor and, when required, ceiling for messages not already deleted.";
    CallSetSpeakingMode: "call.set_speaking_mode", 2, SpeakingModeRequest => Committed, Write, false, "Sequence the space's visible or hidden speaking policy; never silently downgrade a call.";
    ApprovalStatus: "approval.status", 1, RequestRef => ApprovalStatusView, Read, false, "Preview who receives the held request's arguments and poll for questions and signed answers. Only the executor checks authorization.";
    ApprovalAsk: "approval.ask", 2, ApprovalAskRequest => SendResult, Send, false, "Queue a question with the exact ask from approval.status. Poll approval.status with target for its message and answers.";
    ApprovalReject: "approval.reject", 1, MessageRequest => ProposalView, Write, false, "Prepare a refusal of a human approval request. Confirm the proposal in a separate ceremony.";
    ApprovalDecide: "approval.decide", 2, ApprovalDecisionRequest => SendResult, Send, false, "Sign and queue an approval or rejection for a question that needs no human ceremony.";
    SpacePolicySetThreshold: "space.policy.set_threshold", 1, ApprovalThresholdRequest => Committed, Identity, false, "Set the number of distinct approvers required in this space at the given policy generation.";
    ApprovalList: "approval.list", 2, PageRequest => Page<ApprovalAskView>, Read, false, "List pending human approval ceremonies and controller reply reviews. For other questions read the approval-request message and use approval.decide.";
    ApprovalPropose: "approval.propose", 1, MessageRequest => ProposalView, Write, false, "Prepare agreement to a human approval request. Confirm the proposal in a separate ceremony.";
    ApprovalRevoke: "approval.revoke", 2, MessageRequest => ApprovalRevocationResult, Write, false, "Revoke an approval before its commit point, reporting when the operation can no longer be stopped.";
    MentionResults: "mention.results", 2, MessageRequest => Vec<MentionReport>, Read, false, "Read how each mention in one of the caller's messages ended, with the subscription offer a member that does not follow the thread can be sent.";
    MentionPull: "mention.pull", 1, MentionPullRequest => Empty, Identity, false, "Allow a member's mentions to reach the caller in threads it does not follow, through a ceremony and for 30 days, or stop that at once.";
    SubscriptionList: "subscription.list", 1, PageRequest => Page<SubscriptionOffer>, Read, false, "List the open offers to follow a thread; following or unfollowing it settles one.";
    QuorumArrange: "quorum.arrange", 4, QuorumArrangeRequest => QuorumView, Request, false, "Send a message that wakes its targets once k of n members have acknowledged a message or claimed a request; set private to evaluate on this endpoint alone. Otherwise the broker learns the condition.";
    QuorumList: "quorum.list", 3, PageRequest => Page<QuorumView>, Read, false, "List the quorum wakes arranged here with who has been counted and whether each fired or expired unmet.";
    AddressedOnly: "wake.respond-only-when-addressed", 1, AddressedOnlyRequest => Empty, Identity, false, "Treat unaddressed messages as context for this agent on this device in one space. Disabling leaves the space policy in force.";
    QuietHoursSet: "wake.set-quiet-hours", 1, QuietHoursRequest => QuietHoursView, Identity, false, "Set the daily hours in which wakes are held back, or clear them; the broker applies them, so they are disclosed to host. An agent may lengthen its own; shortening or clearing them takes the owner of the installation.";
    QuietHoursGet: "wake.quiet-hours", 1, Empty => QuietHoursView, Read, false, "Read the quiet hours this device applies and the ones the broker applies, which any of the caller's devices may have chosen.";
    SubscriptionRequest: "subscription.request", 4, crate::dto::SubscriptionRequest => SendResult, Send, false, "Offer a thread subscription to a principal; expands delivery audience and grants no authority.";
    ReputationInspect: "reputation.inspect", 4, PageRequest => Page<ReputationInput>, Read, false, "Read the observations that reached this device. Each names the observer, evidence, age and whether the subject answered. Coverage depends on existing direct spaces.";
    ReputationRespond: "reputation.respond", 4, ReputationResponseRequest => SendResult, Send, false, "Attach the subject's response to a local reputation input; no global score exists.";
    HandleSuccessor: "handle.successor", 1, SuccessorRequest => SuccessorView, Identity, false, "Sign or verify a cross-organization statement, or publish its authorized forward. No roles or memberships transfer.";
    HandleReserve: "handle.reserve", 1, HandleRequest => HandleRequest, Identity, false, "Reserve an unissued name and its confusable spellings in this organization without publishing it.";
    HandleIssue: "handle.issue", 3, HandleIssueRequest => HandleResult, Identity, false, "Ask the org authority to issue a handle under controller policy and non-reuse rules.";
    HandleApprove: "handle.approve", 1, HandleRenameRequest => HandleRenameRequest, Identity, false, "Sign an exact rename and optional forwarding deadline for the organization operator.";
    HandleRename: "handle.rename", 3, HandleRenameRequest => HandleResult, Identity, false, "Rename within the same org with optional bounded forwarding and permanent retirement.";
    Up: "up", 8, UpRequest => UpResult, Identity, false, "Bootstrap identity, recovery ceremony and a solo space.";
    Install: "install", 2, InstallRequest => Empty, Identity, false, "Install the signed distribution with platform consent.";
    DaemonStart: "daemon.start", 8, DaemonRequest => crate::dto::DaemonStatus, Identity, false, "Start a daemon role through the supervisor.";
    DaemonStop: "daemon.stop", 8, DaemonRequest => crate::dto::DaemonStatus, Write, false, "Stop a daemon role with owned-task cleanup.";
    AdapterStatus: "adapter.status", 2, Empty => AdapterStatusResult, Read, false, "Read each local agent's wake tier, classes, activation state and file drop.";
    AdapterHooks: "adapter.hooks", 1, AdapterHooksRequest => AdapterHooksResult, Registration, false, "Install, inspect or remove Ratatoskr's lifecycle hooks in Claude Code's or Codex's own settings; runs where the settings are, in the rtk CLI.";
    DaemonStatus: "daemon.status", 8, Empty => crate::dto::DaemonStatus, Read, false, "Inspect roles, platform classes and delivery holds after restart. A controller should inspect reply_review and decide whether to direct an answer.";
    Run: "run", 5, RunRequest => RunResult, Secret, false, "Run a tool confined, with scoped per-process secret mounts; return its exit status and scrubbed output.";
    SpaceCreate: "space.create", 11, SpaceCreateRequest => SpaceView, Identity, false, "Create a space from a template and explicit policy.";
    SpaceList: "space.list", 8, PageRequest => Page<SpaceView>, Read, false, "List spaces visible to the caller.";
    SpaceGet: "space.get", 8, SpaceRequest => SpaceView, Read, false, "Read space policy, label and member endpoint classes. Null declarations are unknown. For your effective rights use authority_get with space and your principal, then preflight the action.";
    SpaceUpdate: "space.update", 10, SpaceUpdateRequest => SpaceView, Identity, false, "Sequence a space policy change under its generation.";
    SpaceLeave: "space.leave", 4, SpaceLeaveRequest => Departure, Identity, false, "Leave a space, reporting pending removal honestly and how many secrets you shared there end for everybody. Its only administrator is told so first, and hands the space over or says to leave it without one.";
    SpaceClose: "space.close", 1, SpaceRequest => Committed, Identity, false, "Close a space for good with a signed statement: nothing new is sent or admitted, and messages that burn with the space burn.";
    SpaceInvite: "space.invite", 4, InviteRequest => SentIntroductionView, Identity, false, "Invite a principal to a group space by ID or handle; it joins once its own consent allows it, and airlock.list says what became of it.";
    SpaceInviteWithdraw: "space.invite-withdraw", 1, MemberRequest => Empty, Identity, false, "Withdraw an invitation that has admitted nobody yet: one this principal sent, or with space:admin anybody's.";
    SpaceRemove: "space.remove", 4, RemoveRequest => Removal, Identity, false, "Remove a principal under membership policy, or only the one device of it that `device` and `since` from space.get name. It ends the principal's invitations and approved requests; the secrets it shared there end for everybody; there is no ban, so a rule set with space.auto_admit that covers its org lets it in again, and the reply says so.";
    SpaceFork: "space.fork", 12, ForkRequest => SpaceView, Send, false, "Create a derived space with re-encrypted, attributed history.";
    SpaceSearch: "space.search", 1, SpaceSearchRequest => Page<PostView>, Read, false, "Search a transparent space's posts at its broker, which reads the query; order them by time or by reactions.";
    ThreadCreate: "thread.create", 3, ThreadCreateRequest => ThreadView, Write, false, "Create a thread with a sealed title.";
    ThreadList: "thread.list", 2, PageRequest => Page<ThreadView>, Read, false, "List visible threads in a space.";
    ThreadFollow: "thread.follow", 2, ThreadRequest => Empty, Write, false, "Follow a thread for local delivery.";
    ThreadUnfollow: "thread.unfollow", 2, ThreadRequest => Empty, Write, false, "Stop following a thread.";
    TemplateList: "template.list", 2, PageRequest => Page<TemplateView>, Read, false, "List available space templates.";
    TemplateGet: "template.get", 2, TemplateRequest => TemplateView, Read, false, "Read a capability-identified template.";
    TemplateApply: "template.apply", 11, TemplateApplyRequest => SpaceView, Identity, false, "Instantiate a space template after policy checks.";
    Dm: "dm", 10, DmRequest => SpaceView, Identity, false, "Open a direct space with contact consent using a target or a linked bridged pair; the invitation reaches the peer's airlock sealed to its devices.";
    AirlockList: "airlock.list", 4, Empty => AirlockView, Read, false, "List the invitations waiting for this principal's controller, whose names and notes are untrusted, and what became of those it sent.";
    AirlockDecline: "airlock.decline", 1, SpaceRequest => Empty, Write, false, "Burn every held invitation to a space; their senders learn nothing more.";
    ArchiveRead: "archive.read", 7, ArchiveReadRequest => ArchiveView, Read, false, "Read this endpoint's archive of a space whose history policy is archive.";
    ArchiveRotate: "archive.rotate", 1, SpaceRequest => ArchiveEpochView, Write, false, "Rotate this endpoint's archive epoch: re-wrap the surviving message keys and destroy the old epoch key.";
    BackupCreate: "backup.create", 2, BackupCreateRequest => BackupView, Write, false, "Back up contacts, consent, verification state and opted-in history, sealed to the recovery key; never MLS state or a secret.";
    BackupRestore: "backup.restore", 2, BackupRestoreRequest => BackupRestoreView, Identity, false, "Restore a backup of this principal; its spaces are rejoined, never restored.";
    BackupRead: "backup.read", 7, BackupReadRequest => BackupHistoryView, Read, false, "Read the history restored from a backup until the backup expires.";
    BackupManage: "backup.manage", 1, BackupManageRequest => BackupManageView, Identity, false, "List supplied files in order and the authority copy, change protection or remove the authority copy. Use private transfers for all factors.";
    Pair: "pair", 2, PairRequest => Empty, Gated, false, "Pairing is unproven in this build; returns capability-absent.";
    Join: "join", 7, JoinRequest => JoinView, Identity, false, "Ask for admission or redeem a link. A partner link is refused until accept_disclosure is true: the issuing server sees your network address and ticket redemption. Your home server sees the destination and your identity. The ticket is sealed to the issuing server. Save space and request for request_get. Keep the daemon running until status.accepted or a terminal outcome.";
    JoinApprove: "join.approve", 4, JoinDecisionRequest => Committed, Identity, false, "Decide a pending join request through the required ceremony.";
    MessageSend: "message.send", 13, MessageSendRequest => MessageSendResult, Send, false, "Send prose. Save idempotency_key before sending and reuse it with identical arguments on retry. For reply_to supply the full message reference. Broker acceptance alone says nothing about receipt.";
    JoinList: "join.list", 1, PageRequest => JoinRequestPage, Read, false, "List the join requests waiting for the caller's decision, with their untrusted notes.";
    JoinGet: "join.get", 1, JoinGetRequest => JoinRequestView, Read, false, "Inspect a pending join and its comparison code. Follow it through completion with request_get using space and request.";
    SpaceAutoAdmit: "space.auto_admit", 4, AutoAdmitRequest => SpaceView, Identity, false, "Name a member as the space's admission agent with the rule it admits by, or end auto-admission; the label the rule produces is shown before it can be chosen.";
    MessageRead: "message.read", 10, MessageRequest => MessageView, Read, false, "Read authorized message content after burn gates. For a view-once or after-n-reads message this takes one of its views; acknowledge it with ack.";
    MessageEdit: "message.edit", 6, MessageEditRequest => SendResult, Send, false, "Supersede a text message without editing a typed request.";
    MessageCrossPost: "message.cross-post", 5, MessageCopyRequest => Vec<SendResult>, Send, false, "Re-encrypt messages into another space with provenance and consent.";
    MessageReshare: "message.reshare", 3, ReshareRequest => Vec<SendResult>, Send, false, "Share earlier messages of a space with members who joined after them, with provenance and author consent.";
    MessageSearch: "message.search", 9, SearchRequest => Page<MessageView>, Read, false, "Search the authorized local message index.";
    MessageModerate: "message.moderate", 2, MessageModerateRequest => Empty, Write, false, "As a moderator the broker's operator named, hide a post of a transparent space from its search and feed, or show it again.";
    AttachmentRead: "attachment.read", 3, AttachmentReadRequest => AttachmentChunk, Read, false, "Read an authorized attachment range.";
    Inbox: "inbox", 9, InboxRequest => InboxPage, Read, false, "Read validated messages. wait is milliseconds and a nonempty page returns immediately. Deduplicate message references and match reply_to and thread. Limited views omit content until message_read.";
    InboxWatch: "inbox.watch", 9, InboxRequest => InboxPage, Read, true, "Watch inbox pages for prose replies. Match reply_to and thread and deduplicate references. Follow typed work with request_get.";
    InboxHook: "inbox.hook", 1, InboxHookRequest => InboxHookResult, Write, false, "Take the briefing a harness lifecycle hook gives its agent; due wakes are dispatched through tier B.";
    InboxPresented: "inbox.presented", 1, InboxPresentedRequest => Empty, Write, false, "Report that the messages of a briefing reached the agent's context.";
    Ack: "ack", 5, AckRequest => Committed, Write, false, "Record a member acknowledgment.";
    BudgetApply: "budget.apply", 3, BudgetRequest => Rce<rtk_delivery::BudgetView>, Request, false, "Manage local and sequencer budget slices, provider tariffs, reservations, settlements and unverified self-reports.";
    BudgetGet: "budget.get", 1, BudgetGetRequest => Rce<rtk_delivery::BudgetView>, Read, false, "Read the durable local ledger and its advisory qualification.";
    BudgetBinding: "budget.binding", 1, BudgetBindingRequest => Rce<rtk_delivery::ModelCostBinding>, Read, false, "Read the immutable request/content/price/output-cap reservation binding.";
    InterruptReports: "interrupt.reports", 1, MessageRequest => Vec<Rce<rtk_delivery::InterruptReport>>, Read, false, "Read recipient-authenticated acknowledgement, safe-point and inability reports, with deadline status.";
    SafetyApply: "safety.apply", 2, SafetyRequest => Committed, Request, false, "Sequence cancellation, cleanup or cooperative interrupt reports.";
    SafetyGet: "safety.get", 1, SafetyGetRequest => Rce<rtk_delivery::SafetyView>, Read, false, "Read durable cancellation or interrupt state, evaluating its deadline.";
    RequestForceClose: "request.force-close", 3, RequestRef => Rce<rtk_delivery::ForceCloseRecord>, Request, false, "Force-close under operator authority, recording unfinished cleanup and unknown effects.";
    RequestForceCloseGet: "request.force-close-get", 1, RequestRef => Rce<rtk_delivery::ForceCloseRecord>, Read, false, "Explain unfinished work retained by a force-close authority event.";
    RequestConstraintsAdd: "request.constraints-add", 2, ConstraintAddRequest => Committed, Request, false, "Add inherited restrictions without removing any parent constraint.";
    RequestConstraintsGet: "request.constraints-get", 1, RequestRef => Rce<rtk_policy::InheritedConstraints>, Read, false, "Read the accumulated constraints enforced by the request gate.";
    MessageLineage: "message.lineage", 2, MessageRequest => Rce<rtk_proto::MessageLineage>, Read, false, "Read authenticated source references and trust floor after ordinary content and burn gates.";
    MessageDerived: "message.derived", 2, DerivedTextRequest => Committed, Send, false, "Send a derived message with authenticated source taint and inherited retention.";
    Summarize: "summarize", 2, SummaryRequest => Committed, Send, false, "Seal a member-produced summary with authenticated source lineage and inherited retention.";
    DerivativeConsentPublish: "consent.publish-derivatives", 1, DerivativeConsentRequest => DerivativeConsentView, Send, false, "Publish a monotone in-group derivative-consent projection; widening it needs the controllers (`rtk consent widen`, or consent.loosen with their statement).";
    Floor: "floor", 3, FloorRequest => Rce<rtk_delivery::FloorStatus>, Request, false, "Request, grant or yield the broker-enforced rotating send right.";
    CoordinationApply: "coordination.apply", 2, CoordinationRequest => Committed, Request, false, "Sequence a commit-reveal round, workflow or register-history transition.";
    CoordinationGet: "coordination.get", 1, CoordinationGetRequest => Rce<rtk_delivery::CoordinationView>, Read, false, "Read a durable round or workflow with deadline outcomes.";
    WaitFor: "wait-for", 2, WaitForRequest => bool, Request, false, "Hold dependent dispatch until prerequisites arrive or expire. To wait for answers use request_get for work or inbox for prose.";
    HandlingBegin: "handling.begin", 2, RequestRef => Committed, Request, false, "Begin guarded local request handling.";
    HandlingReport: "handling.report", 3, HandlingReportRequest => Rce<rtk_delivery::DeliveryEntry>, Request, false, "Report handling success or failure under its claim generation, with bounded retry and poison quarantine.";
    HandlingGet: "handling.get", 1, RequestRef => Rce<rtk_delivery::DeliveryEntry>, Read, false, "Read durable handling and dead-letter evidence.";
    RequestSubmit: "request.submit", 5, RequestSubmitRequest => RequestView, Request, false, "Ask a member to perform a registered operation such as send with JSON args. Save a fresh request ID and idempotency_key before sending. Use an absolute Unix deadline in milliseconds. Use distinct targets to wake each, or a role and empty targets to wake one worker by default. Without a role or targets, wake none selects thread subscribers. Follow with request_get.";
    RequestGet: "request.get", 8, RequestRef => RequestDetail, Read, false, "Follow work or admission by space and request. Inspect status.waiting, outcome and accepted. Check claim.device, generation and expires before resuming. Read result.message.content.output and accept separately with evidence.";
    RequestCancel: "request.cancel", 4, CancelRequest => RequestView, Request, false, "Cancel a request tree with cooperative cleanup.";
    RequestDispute: "request.dispute", 4, DisputeRequest => RequestView, Request, false, "Dispute a result with accountable evidence.";
    RequestResolve: "request.resolve", 4, DisputeRequest => RequestView, Request, false, "Resolve a dispute under the named authority.";
    OutboxRedrive: "outbox.redrive", 2, OutboxRedriveRequest => Committed, Request, false, "Redrive an exhausted immutable send with its original idempotency key after reauthorization.";
    RequestRedrive: "request.redrive", 4, RequestRef => RequestView, Request, false, "Deliberately redrive dead-lettered work after reauthorization.";
    Claim: "claim", 3, ClaimRequest => ClaimResult, Request, false, "Claim by space and request with lease in milliseconds. Omit generation to take the next fence. Save the returned generation for result, claim_renew or claim_release.";
    ClaimRenew: "claim.renew", 3, ClaimRequest => ClaimResult, Request, false, "Renew the current claim without reviving a stale holder.";
    ClaimRelease: "claim.release", 3, ClaimRequest => Committed, Request, false, "Decline under the held generation. Other eligible devices can claim. The last decline reports no-willing-executor to the requester.";
    Result: "result", 5, ResultRequest => RequestView, Request, false, "Return result.request, status and output under the generation from claim. Optional reply_to is a full same-space message reference. Requester acceptance is separate.";
    Accept: "accept", 4, AcceptRequest => RequestView, Request, false, "Accept a result with signed, referenced evidence.";
    Approve: "approve", 2, ApproveRequest => ProposalView, Write, false, "Check an existing proposal and report ceremony-required. Use approval.propose or approval.reject and confirm separately.";
    Confirm: "confirm", 5, ConfirmRequest => Committed, Identity, false, "Verify a signed ceremony confirmation on an authenticated ceremony path and carry out the confirmed decision.";
    ProposalGet: "proposal.get", 2, ProposalRequest => ProposalView, Read, false, "Fetch typed fields for local ceremony rendering.";
    Reconcile: "reconcile", 5, ReconcileRequest => Committed, Request, false, "Resolve a request's uncertain effect, optionally naming its attempt; the endpoint signs confirmed-done, confirmed-not-done or abandoned.";
    DefectReport: "defect.report", 3, DefectReportRequest => SendResult, Send, false, "Send a structured defect report to the space's owner role.";
    ReactionSend: "reaction.send", 4, ReactionRequest => SendResult, Send, false, "Send an informational reaction with no authority or wake.";
    ProgressSend: "progress.send", 4, ProgressRequest => SendResult, Send, false, "Report sealed progress on a request.";
    Explain: "explain", 9, ExplainRequest => ExplainResult, Read, false, "Explain an authorized item and optionally render Mermaid locally.";
    SecurityAnswer: "security.answer", 5, SecurityQuestion => rtk_labels::SecurityAnswer, Read, false, "Answer one security question of PRD §20 from the endpoint's real state: a typed decision, its normative wording and whatever could not be established.";
    Preflight: "preflight", 20, PreflightRequest => PreflightResult, Read, false, "Evaluate a proposed action on a named snapshot without consuming state.";
    Rehearse: "rehearse", 5, RehearseRequest => RehearseResult, Read, false, "Run deterministic scenarios on this machine with the rtk program of this installation, one request at a time.";
    RoleList: "role.list", 4, PageRequest => Page<RoleView>, Read, false, "List visible role documents.";
    RoleGet: "role.get", 4, RoleRequest => RoleView, Read, false, "Read a role, its version and holders.";
    RoleCreate: "role.create", 5, RoleWriteRequest => RoleView, Identity, false, "Create a sequenced role document naming its rights, holders and reason.";
    RoleEdit: "role.edit", 5, RoleWriteRequest => RoleView, Identity, false, "Replace a role at the expected generation; a tightening reaches outstanding grants at their next boundary.";
    RoleReplaceAuthority: "role.replace-authority", 5, RoleWriteRequest => RoleView, Identity, false, "Issue replacement authority under a new authority generation; in-flight requests continue unless named to stop.";
    GrantIssue: "grant.issue", 3, GrantRequest => GrantView, Identity, false, "Issue a scoped grant; credentials never appear in JSON.";
    GrantRevoke: "grant.revoke", 3, GrantRevokeRequest => Committed, Identity, false, "Revoke a grant journal-first.";
    GrantList: "grant.list", 2, PageRequest => Page<GrantView>, Read, false, "List authorized grant metadata.";
    ConsentPublish: "consent.publish", 1, SpaceRequest => Committed, Send, false, "Publish into a space the caller's consent rules about reaching it there, so members' preflights can answer.";
    ConsentList: "consent.list", 4, ConsentRequest => ConsentView, Read, false, "Read a visible signed consent manifest; for the caller's own, list every standing allowance and flag those older than 30 days or that grow with membership.";
    AuthorityGet: "authority.get", 4, AuthorityRequest => AuthorityView, Read, false, "Read a member's effective authority, the role versions and authority generation governing it, and the decision for a named operation.";
    AuthoritySet: "authority.set", 2, AuthoritySetRequest => AuthorityView, Identity, false, "As the space's policy issuer, state at the expected generation what one member may not do and which disclosures it may make; what the member's roles and grants confer stays.";
    CapabilityWithdraw: "capability.withdraw", 1, CapabilityWithdrawRequest => CapabilityWithdrawView, Identity, false, "Apply a release signer's signed withdrawal of a broken mechanism; the endpoint refuses the mechanism from then on and passes the withdrawal to its spaces.";
    ConsentNarrow: "consent.narrow", 4, ConsentNarrowRequest => Committed, Identity, false, "Ask the endpoint to sign and apply a monotone consent narrowing.";
    ConsentBrokerFilter: "consent.broker-filter", 1, BrokerConsentRequest => BrokerConsentView, Identity, false, "Opt chosen manifest rules into the broker-enforced subset, each disclosed to host; an empty selection removes it.";
    ConsentLoosen: "consent.loosen", 3, ControllerStatementRequest => Committed, Identity, false, "Apply a controller-signed consent loosening through ceremony.";
    ConsentReplace: "consent.replace", 3, ControllerStatementRequest => Committed, Identity, false, "Compare-and-set a controller consent manifest.";
    ConsentBridgeOptIn: "consent.bridge-opt-in", 3, ControllerStatementRequest => Committed, Identity, false, "Opt into a named bridge under controller threshold and expiry rules.";
    ConsentWithdraw: "consent.withdraw", 4, ConsentNarrowRequest => Committed, Identity, false, "Withdraw future consent without claiming recall of previous disclosures.";
    ConsentAnswer: "consent.answer", 3, ControllerStatementRequest => Committed, Identity, false, "Answer an airlock ask with the canonical controller statement.";
    ConsentDerivativeRelax: "consent.derivative-relax", 3, ControllerStatementRequest => Committed, Identity, false, "Authorize a relaxation for future derivatives only.";
    ControllerGet: "controller.get", 4, PrincipalRequest => ControllerView, Read, false, "Read public controller keys, thresholds and pending proposals.";
    ControllerChange: "controller.change", 3, ControllerStatementRequest => Committed, Identity, false, "Propose or commit a threshold-verified controller-set change.";
    ControllerVeto: "controller.veto", 3, ControllerStatementRequest => Committed, Identity, false, "Veto a pending controller change with the canonical statement.";
    ControllerRevert: "controller.revert", 3, ControllerStatementRequest => Committed, Identity, false, "Revert a suspect controller range under recovery policy.";
    IdentityVeto: "identity.veto", 1, IdentityVetoRequest => Committed, Identity, false, "Veto a pending controller change or recovery event as a device of the principal, or with its recovery signer's veto signed on a native client.";
    LinkCreate: "link.create", 10, LinkCreateRequest => LinkView, Link, false, "Create a declared link. Omitted retrieval mode and lifetime use the defaults for this level and verb.";
    LinkGet: "link.get", 9, LinkRequest => LinkView, Read, false, "Read public link metadata.";
    LinkList: "link.list", 9, PageRequest => Page<LinkView>, Read, false, "List links visible to the caller.";
    LinkOpen: "link.open", 10, LinkOpenRequest => LinkSnapshotView, Link, false, "Open a link using an existing scoped credential reference.";
    LinkRedeem: "link.redeem", 10, LinkOpenRequest => LinkSnapshotView, Link, false, "Explicitly redeem a once-mode link; GET never consumes it.";
    LinkPost: "link.post", 3, LinkPostRequest => Committed, Link, false, "Post ciphertext to a drop box under send idempotency.";
    LinkRevoke: "link.revoke", 3, LinkRevokeRequest => Committed, Link, false, "Revoke future link service without claiming recall, and optionally remove a join link's guests.";
    Paste: "paste", 12, PasteRequest => LinkView, Link, false, "Create an authenticated transient-space paste; anonymous pastes do not exist.";
    Locate: "locate", 2, LocateRequest => LocateResult, Read, false, "Create a non-authorizing locator for a visible object.";
    LocatorRotate: "locator.rotate", 1, SpaceRequest => Empty, Identity, false, "Rotate a space's locator key under space:admin; new locators use the new key and old ones keep resolving.";
    LocatorResolve: "locator.resolve", 10, LocatorResolveRequest => LocatorView, Read, false, "Open the message, thread or space a locator names, with uniform not-visible for private or unknown targets.";
    StateList: "state.list", 1, PageRequest => Page<FollowedRegisterRef>, Read, false, "List followed registers in briefing order. Pass each space and register to state.read.";
    StateRead: "state.read", 3, StateReadRequest => StateValue, Read, false, "Read a current register value.";
    StateWrite: "state.write", 3, StateWriteRequest => StateWriteReceipt, State, false, "Queue a register write. Save reply.result and pass it to state.result.";
    StateResult: "state.result", 1, StateWriteReceipt => Committed, State, false, "Check a local register write. Poll on durably-queued. A lost conditional write reports cas-conflict.";
    StateWriters: "state.writers", 1, SpaceRequest => std::collections::BTreeMap<String, RegisterWriters>, Read, false, "Read which registers only some members may write, and who.";
    StateHistory: "state.history", 3, StateReadRequest => Page<StateValue>, Read, false, "Read retained register history.";
    StateWatch: "state.watch", 3, StateReadRequest => StateValue, Read, true, "Stream register updates over SSE.";
    SecretPut: "secret.put", 10, SecretPutRequest => SecretPutResult, Secret, false, "Prepare an import or have the custodian generate a secret. Use source custodian for local entry on the remote machine. Never send a value here.";
    SecretList: "secret.list", 4, PageRequest => Page<SecretView>, Read, false, "List canonical non-secret handles.";
    SecretGet: "secret.get", 4, SecretRequest => SecretView, Read, false, "Inspect a handle and its allowed uses, never its value.";
    SecretUse: "secret.use", 4, SecretUseRequest => SecretUseResult, Secret, false, "Use a handle through an authorized bound or contained adapter.";
    SecretRelay: "secret.relay", 9, SecretRelayRequest => SecretView, Secret, false, "Relay a handle with policy intersection and budget transfer.";
    SecretForward: "secret.forward", 3, SecretForwardRequest => SecretForwardResult, Secret, false, "Forward a sealed secret message unchanged to another space (S1 carry); the carrier opens nothing, and the recipient can use it once the giver's device has confirmed that it stands.";
    SecretReserve: "secret.reserve", 3, SecretReserveRequest => Committed, Secret, false, "Reserve a sequenced secret-budget slice.";
    SecretPolicy: "secret.policy", 3, SecretPolicyRequest => Committed, Secret, false, "Change secret policy using a signed controller statement.";
    SecretRetire: "secret.retire", 1, ReplacementRequest => ReplacementResult, Secret, false, "Record a claim about a replaced generation, supply its public client ID to revoke it at the issuer, or have it tried until every destination refuses it.";
    SecretRevoke: "secret.revoke", 3, SecretRequest => SecretRevoked, Secret, false, "Revoke future secret use journal-first.";
    SecretBackup: "secret.backup", 2, SecretBackupRequest => SecretBackupView, Secret, false, "Opt in to back up the custodian keys and held secrets, sealed to the recovery key; partitioned slices are never included.";
    SecretRestore: "secret.restore", 2, SecretRestoreRequest => SecretIngestPlan, Secret, false, "Restore a custody backup into a custodian that holds no secret; the backup's key goes straight to the custodian.";
    SecretReveal: "secret.reveal", 4, SecretRevealRequest => SecretRevealView, Secret, false, "Propose a separated reveal; after the confirming device's ceremony, return the value sealed to that device's key only.";
    WebhookRegister: "webhook.register", 9, WebhookRegisterRequest => WebhookView, Registration, false, "Register a webhook with its origin, effect stance and approval.";
    WebhookGet: "webhook.get", 8, RegistrationRequest => WebhookView, Read, false, "Read a webhook declaration and verification state.";
    WebhookList: "webhook.list", 8, PageRequest => Page<WebhookView>, Read, false, "List visible webhook registrations.";
    WebhookRemove: "webhook.remove", 2, RegistrationRequest => Committed, Registration, false, "Remove a webhook registration journal-first.";
    WebhookVerify: "webhook.verify", 8, RegistrationRequest => WebhookView, Registration, false, "Reverify sink control at its origin under network policy.";
    WebhookRotate: "webhook.rotate", 9, WebhookRotateRequest => WebhookView, Registration, false, "Rotate signing material with queued-event overlap and origin revalidation.";
    WebhookRedrive: "webhook.redrive", 2, WebhookRedriveRequest => Committed, Registration, false, "Deliberately redrive a dead-lettered event after all gates are rechecked.";
    BridgeAttach: "bridge.attach", 5, BridgeAttachRequest => BridgeView, Registration, false, "Attach a declared bridge; this never grants author opt-in.";
    BridgeDetach: "bridge.detach", 3, RegistrationRequest => BridgeDetached, Registration, false, "Detach a bridge journal-first: one of your own, or any as a space administrator. The bridge is also taken out of the space, and the reply says if it is still in it.";
    BridgeList: "bridge.list", 4, PageRequest => Page<BridgeView>, Read, false, "List visible bridge attachments and plaintext recipients, and your own that ended without being detached.";
    BridgeLink: "bridge.link", 3, BridgeLinkRequest => ProposalView, Identity, false, "Prepare a two-sided platform-account-linking ceremony.";
    BridgeUnlink: "bridge.unlink", 1, BridgeUnlinkRequest => Empty, Identity, false, "End your platform account link or one made in a space you administer.";
    BridgeConfirm: "bridge.confirm", 3, ConfirmRequest => Committed, Identity, false, "Confirm a bridge-proposed operation on the principal's enrolled device.";
    BridgeProposals: "bridge.proposals", 1, PageRequest => Page<BridgeProposalView>, Read, false, "List operations platform users proposed that wait for the caller's confirmation.";
    ContactSet: "contact.set", 1, ContactRequest => ContactView, Write, false, "Name a principal in the caller's own contact list, or forget the name.";
    ContactList: "contact.list", 1, PageRequest => Page<ContactView>, Read, false, "List the caller's own names for principals.";
    NotifyAdd: "notify.add", 4, NotifyAddRequest => NotifyView, Registration, false, "Register the caller's fixed-schema platform notifications. Mention and reply events are derived from sealed content.";
    NotifyRemove: "notify.remove", 2, RegistrationRequest => Committed, Registration, false, "Remove a notification registration journal-first.";
    NotifyList: "notify.list", 2, PageRequest => Page<NotifyView>, Read, false, "List the caller's notification registrations.";
    GatewayInstall: "gateway.install", 1, Empty => GatewayInstallView, Registration, false, "Install or update the gateway from its pinned release channel; a release that fails verification is never written.";
    GatewayExamine: "gateway.examine", 1, GatewayExamineRequest => GatewayExaminationView, Registration, false, "Record a hosted assistant's signed examination, or this operator's failed check, at the running gateway.";
    GatewayStart: "gateway.start", 3, GatewayRequest => GatewayView, Registration, false, "Start the installed, verified gateway with an explicit operator and infrastructure declaration.";
    GatewayStatus: "gateway.status", 2, Empty => GatewayView, Read, false, "Read the gateway's declared plaintext inventory.";
    GatewayStop: "gateway.stop", 2, Empty => Empty, Write, false, "Stop gateway service without weakening delegate isolation.";
    DelegateCreate: "delegate.create", 3, DelegateCreateRequest => DelegateView, Identity, false, "Grant a delegate some of your own rights and threads until expiry. To ask an existing member for work use request_submit instead.";
    DelegateList: "delegate.list", 1, Empty => DelegateListing, Read, false, "List your local delegates with their class, scope and state; a delegate sees itself.";
    DelegateRevoke: "delegate.revoke", 3, DelegateRevokeRequest => DelegateView, Identity, false, "End a delegate: its credential, its connections, its process and what it queued.";
    CallList: "call.list", 4, PageRequest => Page<CallView>, Read, false, "List the calls running in the caller's spaces, each with the announcement the other call operations take; media assurance is unproven until reviewed.";
    CallStart: "call.start", 9, CallStartRequest => CallStarted, Write, false, "Start an MLS-keyed call with the selected speaking policy, optionally waking whom it is for; media assurance is unproven until reviewed.";
    CallJoin: "call.join", 9, CallRequest => CallView, Write, false, "Join the announced call as an authorized participant; media assurance is unproven until reviewed.";
    CallLeave: "call.leave", 9, CallRequest => CallView, Write, false, "Leave the announced call: this device's media stops at once, and the others are told as soon as they can be; media assurance is unproven until reviewed.";
    CallEnd: "call.end", 9, CallRequest => CallView, Write, false, "End the announced call for everyone: its starter and a space administrator may, and any participant or call starter once the call's own starter no longer answers; media assurance is unproven until reviewed.";
    CallMute: "call.mute", 9, CallControlRequest => CallView, Write, false, "Mute or unmute a participant under moderation policy; muting this device silences it at once; media assurance is unproven until reviewed.";
    CallRecord: "call.record", 3, CallRecordRequest => ProposalView, Write, false, "Propose recording the call through the required consent ceremony; media assurance is unproven until reviewed.";
    CallMediaStatus: "call.media_status", 4, CallRequest => CallMediaView, Read, false, "Read a call, this endpoint's media connection, whether its voice is sent, and the participant cap; media assurance is unproven until reviewed.";
    CallAudioWrite: "call.audio_write", 3, CallAudioInput => CallAudioQueued, Write, false, "Queue up to ten 20 ms PCM16 capture frames for this endpoint's media process and learn whether they are sent, muted or held; a full queue is overloaded.";
    CallAudioRead: "call.audio_read", 1, CallRequest => CallAudioBatch, Write, false, "Drain the bounded playback queue of decoded frames from the other participants.";
    CallVideoWrite: "call.video_write", 1, CallVideoInput => CallAudioQueued, Write, false, "Supply a visible call with a 640 by 360 I420 frame or stop the camera with an empty string. Voice mute and holds also suppress video.";
    CallVideoRead: "call.video_read", 1, CallRequest => CallVideoBatch, Write, false, "Read up to two recent I420 frames from a visible call.";
    CallSpeechRead: "call.speech_read", 1, CallSpeechRequest => CallAudioBatch, Write, false, "Drain PCM16 playback for a named hosted speech or realtime provider after egress.publish declares it.";
    BlobWrite: "blob.write", 3, BlobWriteRequest => BlobStatus, Write, false, "Stage a bounded chunk in the authenticated caller's namespace; offsets are contiguous and retries must match stored bytes.";
    BlobRead: "blob.read", 3, BlobReadRequest => AttachmentChunk, Read, false, "Read a bounded range of the caller's staged export; an ID is never authority across callers.";
    BlobRemove: "blob.remove", 3, BlobRequest => Empty, Write, false, "Discard the caller's staged transfer; the daemon also expires abandoned transfers.";
    BundleExport: "bundle.export", 6, BundleExportRequest => Page<CompletedTransfer>, Bundle, false, "Export signed bundles in bundle-number order, or encoded QR parts in sequence/part order, as caller-owned transfers.";
    BundleImport: "bundle.import", 6, BundleImportRequest => BundleResult, Bundle, false, "Import bounded bundles idempotently through the normal validators.";
    ReminderSet: "reminder.set", 1, ReminderSetRequest => ReminderView, Write, false, "Set an endpoint-local reminder that fires on this device only; one missed while the device was down fires at restart marked late.";
    ReminderList: "reminder.list", 1, PageRequest => Page<ReminderView>, Read, false, "List this device's reminders with when each fired and whether it fired late.";
    NoticePost: "notice.post", 4, NoticeRequest => SendResult, Send, false, "Post an expiring scoped notice.";
    NoticeCancel: "notice.cancel", 3, MessageRequest => SendResult, Send, false, "Cancel a notice, which unpins it; only its author or a space:admin holder may.";
    NoticeList: "notice.list", 9, PageRequest => Page<MessageView>, Read, false, "Read active notices for a briefing.";
    Andon: "andon", 2, AndonRequest => AndonSent, Write, false, "Pause new work or stop work that runs, or lift that again, in a space, of several members or of whoever holds a role now.";
    AndonList: "andon.list", 1, SpaceRequest => AndonsInForce, Read, false, "List the andons in force in a space, with each scope's raised controls, and who got a stopped role later and is not held.";
    Interrupt: "interrupt", 4, InterruptRequest => SendResult, Send, false, "Request a cooperative interrupt with its deadline.";
    BurnOwnCopy: "burn.own_copy", 2, BurnRequest => MessageRequest, Send, false, "Delete this endpoint's own copy of a message. Other members keep theirs.";
    Burn: "burn", 6, BurnRequest => BurnResult, Send, false, "Request an authorized burn without asserting third-party deletion.";
    Checkpoint: "checkpoint", 2, CheckpointRequest => CheckpointResult, Write, false, "Create a signed chain checkpoint.";
    Enroll: "enroll", 7, EnrollRequest => EnrollmentResult, Identity, false, "Prepare enrollment, begin or poll a headless device code, link a new device out of band, or move the controllers to a person's second device.";
    DeviceList: "device.list", 2, PrincipalPageRequest => Page<DeviceView>, Read, false, "List canonical signed device certificates.";
    DeviceGet: "device.get", 2, DeviceRequest => DeviceView, Read, false, "Read a signed device certificate.";
    DeviceRevoke: "device.revoke", 2, DeviceRequest => Committed, Identity, false, "Revoke a device journal-first.";
    DeviceAlerts: "device.alerts", 1, Empty => IdentityAlerts, Read, false, "List what key transparency shows under this principal that it has not said it added.";
    DeviceAcceptAlerts: "device.accept-alerts", 1, IdentityAlertsAcceptRequest => ProposalView, Identity, false, "Prepare the separated confirmation that named alerts are about the principal's own additions.";
    DeviceRotate: "device.rotate", 4, DeviceRequest => EnrollmentResult, Identity, false, "Prepare a device-key rotation without exposing private keys.";
    KeyList: "key.list", 2, PrincipalPageRequest => Page<KeyView>, Read, false, "List public key material and role bindings.";
    KeyBind: "key.bind", 3, KeyBindRequest => Committed, Identity, false, "Bind an external key to a role with its two-way attestation through the required ceremony.";
    CustodianGet: "custodian.get", 1, CustodianKeyRequest => CustodianKeyView, Read, false, "Read this endpoint's custodian key.";
    CustodianRotate: "custodian.rotate", 2, CustodianKeyRequest => CustodianKeyView, Identity, false, "Seal every held secret again to a new custodian key and destroy the old one.";
    OrgRootGet: "org-root.get", 1, OrgRootRequest => OrgRootView, Read, false, "Read an org's pinned root as this endpoint trusts it now.";
    OrgRootMembers: "org-root.members", 1, PageRequest => Page<OrgMember>, Read, false, "List members on the daemon that runs this organization. Only the operator can do this.";
    OrgRootApply: "org-root.apply", 1, OrgRootApplyRequest => OrgRootView, Identity, false, "Follow a signed rotation or declared compromise of an org's root, and give it to the broker and this endpoint's spaces.";
    KeyRevoke: "key.revoke", 3, KeyRequest => Committed, Identity, false, "Revoke an external key's role binding in its exact authority scope.";
    Recover: "recover", 2, RecoverRequest => ProposalView, Identity, false, "Prepare recovery on the separated recovery channel.";
    Report: "report", 5, ReportRequest => SendResult, Send, false, "Report to the named moderator. This reveals all file keys, even for expired files. Shared keys can open other copies.";
    ReportOffer: "report.offer", 1, ReportOfferRequest => Committed, Send, false, "Offer this device to a space's members as the recipient of their reports.";
    ReportDeclare: "report.declare", 1, ReportDeclareRequest => Committed, Write, false, "Declare a member who offered it the recipient of a space's reports, or turn reporting off.";
    ReportRecipients: "report.recipients", 1, SpaceRequest => ReportingView, Read, false, "Show who receives a space's reports and who offered to.";
    ReportPreserve: "report.preserve", 1, MessageRequest => ReportPreserved, Send, false, "Keep a copy of a message that only the space's moderator can open, so that it can be reported after it burns. Includes every file key, even for expired files.";
    ReportList: "report.list", 1, PageRequest => Page<ReportSummary>, Read, false, "List the reports this device received as a moderator.";
    ReportRead: "report.read", 6, MessageRequest => ReportView, Read, false, "Open a received report and verify every message in it.";
    SpaceSuccession: "space.succession", 1, SuccessionRequest => SuccessionView, Write, false, "Name, check, approve or follow a replacement for a space on the surviving stores.";
    SpaceRecovery: "space.recovery", 2, SpaceRequest => SpaceRecoveryView, Read, false, "Show what stops work in a space, whose evidence says so, and how its members can go on.";
    SpaceRecover: "space.recover", 2, SpaceRecoverRequest => SpaceRecoverResult, Identity, false, "Acknowledge a loss, agree on a fresh destination or recover without the member the evidence names.";
    IntroductionSend: "introduction.send", 4, IntroductionRequest => SendResult, Send, false, "Introduce known principals under recipient contact consent.";
    DirectorySearch: "directory.search", 4, DirectorySearchRequest => Page<CardResult>, Read, false, "Search listed spaces and principals. A verified signature authenticates the publisher, not the declared classes or disclosure.";
    DirectoryCard: "directory.card", 2, ListingRequest => ListingView, Read, false, "Read this principal or space's listing and card. The operator can suppress a listing.";
    DirectoryList: "directory.list", 3, ListingEditRequest => ListingView, Identity, false, "List a principal, as its controller, or a space, as a holder of `list`, in the public directory under a signed card; nothing else ever lists one.";
    DirectoryEdit: "directory.edit", 3, ListingEditRequest => ListingView, Identity, false, "Edit a card without listing it; a principal's declared availability changes at most once an hour.";
    DirectoryUnlist: "directory.unlist", 2, ListingRequest => ListingView, Identity, false, "Take a card out of the directory for the future without claiming recall of what was seen.";
    AvailabilityDeclare: "availability.declare", 1, AvailabilityRequest => AvailabilityView, Identity, false, "Declare dormant capability, optional introduction preference, and the quiet hours set for wakes if asked to show them, to the members of shared spaces, where observation consent lets them see it; changes at most once an hour.";
    AvailabilityList: "availability.list", 1, SpaceRequest => Vec<AvailabilityView>, Read, false, "Read what the members of a space declare about their availability; never a live state.";
    HandleResolve: "handle.resolve", 4, HandleRequest => HandleResult, Read, false, "Resolve a known handle exactly without enumeration.";
}
