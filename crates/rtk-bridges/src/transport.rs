//! Production HTTP transport through the existing authenticated custodian use socket. The
//! endpoint supplies its passport signer; only the custodian injects a credential and dials.
use crate::outbound::{PlatformRequest, PlatformTransport};
use crate::{Platform, Result};
use rtk_custodian::{
    protocol::{GateAnswer, GateCall, UseCall},
    sidecar::{HttpOutput, HttpUse},
};
use rtk_sdk::{CallResult, EffectPermit, ExternalResponse};
use rtk_types::{Outcome, SecretHandleId};
use std::{future::Future, path::PathBuf, sync::Arc};

/// The endpoint gate owns cell attestations, token and current GateFacts. The passport must
/// bind the content hash and permit; the custodian independently checks all these fields.
pub trait UseAuthorizer: Send + Sync {
    fn authorize(
        &self,
        handle: SecretHandleId,
        request: HttpUse,
        permit: &EffectPermit,
    ) -> impl Future<Output = Result<UseCall>> + Send;
}
pub struct CustodianHttp<A> {
    socket: PathBuf,
    token: Arc<rtk_ipc::ClientToken>,
    origin: rtk_net::Origin,
    platform: Platform,
    authorizer: A,
}
impl<A: UseAuthorizer> CustodianHttp<A> {
    pub fn new(
        socket: PathBuf,
        token: Arc<rtk_ipc::ClientToken>,
        origin: rtk_net::Origin,
        platform: Platform,
        authorizer: A,
    ) -> Result<Self> {
        if !origin.as_str().starts_with("https://") {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(Self {
            socket,
            token,
            origin,
            platform,
            authorizer,
        })
    }
}
impl<A: UseAuthorizer> PlatformTransport for CustodianHttp<A> {
    fn origin(&self) -> &str {
        self.origin.as_str()
    }
    async fn send(
        &self,
        handle: SecretHandleId,
        request: PlatformRequest,
        permit: &EffectPermit,
    ) -> CallResult {
        let refused = |o: Outcome| {
            CallResult::Refused(ExternalResponse {
                status: Some(403),
                body: o.to_string().into_bytes(),
            })
        };
        if request.method == "SMTP" {
            return refused(Outcome::CapabilityAbsent);
        }
        let placeholder = "rtk-bridge-credential-placeholder";
        let prefix = if self.platform == Platform::Discord {
            "Bot"
        } else {
            "Bearer"
        };
        let http = HttpUse {
            origin: self.origin.as_str().into(),
            method: request.method,
            path: request.path,
            headers: vec![
                ("authorization".into(), format!("{prefix} {placeholder}")),
                ("content-type".into(), request.content_type),
            ],
            body: request.body,
            placeholder: placeholder.into(),
        };
        let Ok(encoded) = http.encode() else {
            return refused(Outcome::Malformed);
        };
        let call = match self.authorizer.authorize(handle, http, permit).await {
            Ok(call) => call,
            Err(e) => return refused(e.0),
        };
        if call.passport.statement.handle != handle
            || call.passport.statement.space != permit.space
            || call.passport.statement.request_id != permit.request
            || call.passport.statement.effect != permit.custodian_effect()
            || call.content.as_ref().map(|content| content.as_slice()) != Some(encoded.as_slice())
        {
            return refused(Outcome::PolicyDenied);
        }
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            rtk_custodian::serve::gate(&self.socket, &self.token, &GateCall::Use(Box::new(call))),
        )
        .await;
        let unknown = || {
            CallResult::Ambiguous(ExternalResponse {
                status: None,
                body: vec![],
            })
        };
        match answer {
            Ok(Ok(GateAnswer::Use(answer))) => match answer.result {
                rtk_proto::UseResult::Done { output, .. } => {
                    let Ok(output) = rtk_codec::from_slice::<HttpOutput>(&output) else {
                        return unknown();
                    };
                    let response = ExternalResponse {
                        status: Some(output.status),
                        body: output.body,
                    };
                    match output.status {
                        200..=299 => CallResult::Done(response),
                        400 | 401 | 403 | 404 | 410 | 413 | 422 => CallResult::Refused(response),
                        _ => CallResult::Ambiguous(response),
                    }
                }
                rtk_proto::UseResult::Refused(Outcome::OutcomeUnknown { .. }) => unknown(),
                rtk_proto::UseResult::Refused(outcome) => refused(outcome),
            },
            Ok(Ok(GateAnswer::Refused(outcome))) => refused(outcome),
            _ => unknown(),
        }
    }
}
