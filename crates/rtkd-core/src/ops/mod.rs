//! Operation dispatch for the local API.
//!
//! Each operation family has one module. The router is deliberately boring: it only selects a
//! family and never makes a domain decision. A family maps its DTO to the SDK (when its slice is
//! implemented), converts SDK outcomes through the shared daemon error boundary, and otherwise
//! returns the exact `target-unavailable` seam named in the implementation report. Streaming
//! operations reuse the API server's change feed; a family performs one authorized read per SSE
//! wake and never owns an unbounded producer task. Ceremony operations are routed by the same
//! family module, where proposal creation and confirmation remain separate typed steps.
#![cfg(unix)]

use crate::{Error, Result, config::ConfigStore, endpoint::EndpointRuntime};
use crate::{custody::CustodianPeer, process::ProcessRole};
use rtk_api::{OperationId, Request};
use rtk_types::{HasOutcome, Outcome};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc};
use tokio::sync::watch;

pub mod call;
pub mod config;
pub mod daemon;
pub mod device;
pub mod diagnostics;
pub mod gateway;
pub mod governance;
pub mod handle;
pub mod integration;
pub mod key;
pub mod link;
pub mod message;
pub mod notification;
pub mod request;
pub mod secret;
pub mod space;
pub mod thread;
pub mod transfer;
pub mod up;

/// Shared state made available to every family module.
pub struct DispatchContext {
    pub endpoint: Option<Arc<EndpointRuntime>>,
    pub config: ConfigStore,
    pub classes: rtk_api::dto::ClassReport,
    pub running: Vec<rtk_api::dto::DaemonRole>,
    pub peers: Vec<(ProcessRole, crate::supervisor::RoleHandle)>,
    pub custodian: Option<CustodianPeer>,
    pub state_dir: PathBuf,
    pub embedded_broker: bool,
    pub gateway: gateway::Manager,
    pub join_driver: tokio::sync::Mutex<Option<rtk_sdk::JoinDriver>>,
    pub changes: watch::Sender<u64>,
}

impl DispatchContext {
    pub async fn close_joins(&self) {
        if let Some(driver) = self.join_driver.lock().await.take() {
            driver.close().await;
        }
    }
    pub async fn resume_joins(&self) {
        let mut driver = self.join_driver.lock().await;
        if driver.is_none()
            && let Ok(endpoint) = self.endpoint()
            && let Ok(client) = endpoint.sequencer().await
        {
            *driver = Some(rtk_sdk::JoinDriver::start(
                endpoint.endpoint().clone(),
                client,
            ));
        }
    }
    pub fn endpoint(&self) -> Result<Arc<EndpointRuntime>> {
        for (_, peer) in &self.peers {
            peer.check()?;
        }
        self.endpoint
            .clone()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "endpoint assembly"))
    }
}

pub fn unavailable(operation: OperationId, reason: &'static str) -> Result<Value> {
    crate::api::reported(operation, Outcome::TargetUnavailable, None, Some(reason))
}

pub fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "daemon operation")
}

/// Route an exhaustive typed request to exactly one family module.
pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    context.resume_joins().await;
    if let Request::RequestGet(input) = &request
        && let Some(value) = governance::join_read(&context, input).await?
    {
        return Ok(value);
    }
    let joins = context.clone();
    use OperationId::*;
    let result = match operation {
        ConfigGet | ConfigSet => config::dispatch(operation, request, context).await,
        DaemonStart | DaemonStop | DaemonStatus | Install => {
            daemon::dispatch(operation, request, context).await
        }
        Up => up::dispatch(operation, request, context).await,
        DeviceList | DeviceGet | DeviceRevoke | DeviceRotate | Enroll | Recover => {
            device::dispatch(operation, request, context).await
        }
        KeyList | KeyBind | KeyRevoke => key::dispatch(operation, request, context).await,
        HandleIssue | HandleRename | HandleResolve => {
            handle::dispatch(operation, request, context).await
        }
        SpaceCreate
        | SpaceList
        | SpaceGet
        | SpaceUpdate
        | SpaceLeave
        | SpaceInvite
        | SpaceRemove
        | SpaceFork
        | SpacePolicySetEnvelope
        | SpaceLegalHoldApply
        | Dm
        | TemplateList
        | TemplateGet
        | TemplateApply => space::dispatch(operation, request, context).await,
        ThreadCreate | ThreadList | ThreadFollow | ThreadUnfollow => {
            thread::dispatch(operation, request, context).await
        }
        MessageSend | MessageRead | MessageEdit | MessageCrossPost | MessageSearch
        | AttachmentRead | Inbox | InboxWatch | Ack | ReactionSend | ProgressSend | NoticePost
        | NoticeList | IntroductionSend | Report | Burn | Checkpoint | ApprovalRevoke
        | SubscriptionRequest | ReputationInspect | ReputationRespond => {
            message::dispatch(operation, request, context).await
        }
        RequestSubmit | RequestGet | RequestCancel | RequestDispute | RequestResolve
        | RequestRedrive | Claim | ClaimRenew | ClaimRelease | Result | Accept | Reconcile => {
            request::dispatch(operation, request, context).await
        }
        SecretPut | SecretList | SecretGet | SecretUse | SecretRelay | SecretReserve
        | SecretPolicy | SecretRevoke | SecretReveal | Run => {
            secret::dispatch(operation, request, context).await
        }
        RoleList
        | RoleGet
        | RoleCreate
        | RoleEdit
        | RoleReplaceAuthority
        | GrantIssue
        | GrantRevoke
        | GrantList
        | ConsentList
        | ConsentNarrow
        | ConsentLoosen
        | ConsentReplace
        | ConsentBridgeOptIn
        | ConsentWithdraw
        | ConsentAnswer
        | ConsentDerivativeRelax
        | ControllerGet
        | ControllerChange
        | ControllerVeto
        | ControllerRevert
        | Approve
        | Confirm
        | ProposalGet
        | Join
        | JoinApprove
        | Andon
        | Interrupt => governance::dispatch(operation, request, context).await,
        LinkCreate | LinkGet | LinkList | LinkOpen | LinkRedeem | LinkPost | LinkRevoke | Paste
        | Locate | LocatorResolve => link::dispatch(operation, request, context).await,
        GatewayStart | GatewayStatus | GatewayStop | DelegateCreate | DelegateRevoke => {
            gateway::dispatch(operation, request, context).await
        }
        WebhookRegister | WebhookGet | WebhookList | WebhookRemove | WebhookVerify
        | WebhookRotate | WebhookRedrive | BridgeAttach | BridgeDetach | BridgeList
        | BridgeLink | BridgeConfirm | NotifyAdd | NotifyRemove | NotifyList | DirectorySearch => {
            integration::dispatch(operation, request, context).await
        }
        CallStart | CallJoin | CallLeave | CallEnd | CallMute | CallRecord
        | CallSetSpeakingMode => call::dispatch(operation, request, context).await,
        BlobWrite | BlobRead | BlobRemove | BundleExport | BundleImport => {
            transfer::dispatch(operation, request, context).await
        }
        StateRead | StateWrite | StateHistory | StateWatch => {
            diagnostics::dispatch(operation, request, context).await
        }
        Evidence | Explain | Preflight | Rehearse | Pair => {
            diagnostics::dispatch(operation, request, context).await
        }
    };
    joins.resume_joins().await;
    result
}

pub fn space_view(info: &rtk_sdk::SpaceInfo) -> rtk_api::dto::SpaceView {
    rtk_api::dto::SpaceView {
        space: info.space,
        name: info.template.id().to_owned(),
        confidentiality: info.confidentiality,
        discoverability: info.discoverability,
        label: info.label,
        policy_generation: info.policy_generation,
        required_capabilities: Vec::new(),
    }
}
