//! Authenticated V client (§7.11 E-INV). rtk-authority implements the matching verifier
//! service. This client checks signed replies on ComputePool and supplies only verified
//! quorum evidence to rtk-secrets; it does not duplicate epoch, quorum or redemption decisions.
//! CustodianConfig selects a pinned V-set at first open. Every state commit and protected
//! transition obtains its online proof before the anchored write. With no selection the
//! labeled, operator-local bootstrap exception remains explicit.
use crate::{Error, Result};
use rtk_crypto::{ComputePool, KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{Signed, Statement};
use rtk_secrets::epoch::{Authorization, Epoch, QuorumEvidence, VerifierState};
use rtk_secrets::{AuthorizationId, ReleaseId};
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

/// The same one-shot command rtk-secrets authorizes. IDs are supplied by the custodian's RNG;
/// retries send the identical request. The authority must durably deduplicate these IDs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizeRequest {
    pub custodian: rtk_crypto::X25519Public,
    pub id: AuthorizationId,
    pub epoch: Epoch,
    pub command: [u8; 32],
    pub release: Option<ReleaseId>,
    pub anchor: Option<CommitProposal>,
}
/// The signed anchor proposal lets V enforce its own single-headed CAS. The commit
/// command is recomputed from these fields; opaque command hashes alone cannot fence forks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitProposal {
    pub previous: rtk_secrets::epoch::AnchoredHead,
    pub next_digest: [u8; 32],
}
impl Statement for AuthorizeRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.custodian.v-request", KeyClass::Device)
    }
}
/// A verifier's signed decision, bound to every request field and the named V principal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizeVote {
    pub verifier: PrincipalId,
    pub request: AuthorizeRequest,
}
impl Statement for AuthorizeVote {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.custodian.v-vote", KeyClass::Verifier)
    }
}

#[derive(Clone)]
pub struct VerifierEndpoint {
    pub principal: PrincipalId,
    pub key: VerifyingKey,
    pub url: rtk_net::Destination,
    pub network: rtk_net::Network,
}
/// A pinned V-set selected by the authority/KT assembler. Selecting another set at open
/// never resets stored authorization history: a configuration mismatch returns epoch-stale.
pub struct VerifierConfig {
    pub(crate) set: rtk_secrets::epoch::VerifierSet,
    client: VClient,
}
impl VerifierConfig {
    pub fn new(
        set: rtk_secrets::epoch::VerifierSet,
        endpoints: Vec<VerifierEndpoint>,
        compute: Arc<ComputePool>,
    ) -> Result<Self> {
        set.validate()?;
        if endpoints
            .iter()
            .map(|e| e.principal)
            .collect::<BTreeSet<_>>()
            != set.members
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(Self {
            set,
            client: VClient::new(endpoints, compute)?,
        })
    }
}

/// Concrete HTTPS client. Endpoint identities come from the selected V-set, not from cells.
pub struct VClient {
    endpoints: Vec<VerifierEndpoint>,
    compute: Arc<ComputePool>,
}
impl VClient {
    pub fn new(endpoints: Vec<VerifierEndpoint>, compute: Arc<ComputePool>) -> Result<Self> {
        let principals: BTreeSet<_> = endpoints.iter().map(|e| e.principal).collect();
        let keys: BTreeSet<_> = endpoints.iter().map(|e| e.key.to_bytes()).collect();
        if endpoints.is_empty()
            || endpoints.len() > 16
            || principals.len() != endpoints.len()
            || keys.len() != endpoints.len()
            || endpoints
                .iter()
                .any(|e| e.url.protocol() != rtk_net::Protocol::Https)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(Self { endpoints, compute })
    }
    /// Call the configured quorum for an already signed request. State changes only after
    /// all evidence is checked; an offline V cannot produce an authorization or a commit.
    pub async fn authorize(
        &self,
        request: Signed<AuthorizeRequest>,
        state: &mut VerifierState,
    ) -> Result<(Authorization, QuorumEvidence)> {
        if request.statement.epoch != state.epoch() {
            return Err(Outcome::EpochStale.into());
        }
        if let Some(proposal) = &request.statement.anchor {
            let anchor = rtk_secrets::epoch::AnchorGuard::new(proposal.previous.clone());
            if anchor.commit_command(proposal.next_digest, request.statement.epoch)?
                != request.statement.command
                || request.statement.release.is_some()
            {
                return Err(Outcome::Malformed.into());
            }
        }
        let body = rtk_codec::to_vec(&request)?;
        let expected = request.statement;
        let mut tasks = JoinSet::new();
        for endpoint in self.endpoints.clone() {
            let (body, expected, compute) = (body.clone(), expected.clone(), self.compute.clone());
            tasks.spawn(async move {
                let mut outgoing = rtk_net::HttpRequest::new(
                    http::Method::POST,
                    endpoint.url,
                    Zeroizing::new(body),
                );
                outgoing.headers.insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/ratatoskr-rce"),
                );
                let response = endpoint
                    .network
                    .send(
                        outgoing,
                        rtk_net::Limits {
                            request_bytes: 65536,
                            response_bytes: 65536,
                            ..rtk_net::Limits::default()
                        },
                        rtk_net::SendProgress::default(),
                    )
                    .await
                    .map_err(|_| Error::from(Outcome::SecretBudgetUnreachable))?;
                if !response.status.is_success() {
                    return Err(Outcome::SecretBudgetUnreachable.into());
                }
                let body = response.body;
                compute
                    .submit(move || {
                        let vote: Signed<AuthorizeVote> = rtk_codec::from_slice_with_limits(
                            &body,
                            rtk_codec::Limits {
                                max_size: 65536,
                                max_depth: 16,
                                max_seq_len: 256,
                            },
                        )
                        .map_err(|_| Error::from(Outcome::Malformed))?;
                        let vote = vote.verify(&endpoint.key)?;
                        if vote.verifier != endpoint.principal || vote.request != expected {
                            return Err(Error::from(Outcome::EpochStale));
                        }
                        Ok(vote.verifier)
                    })?
                    .await?
            });
        }
        let mut signers = BTreeSet::new();
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok(principal)) => {
                    signers.insert(principal);
                }
                Ok(Err(error)) if error.outcome == Outcome::SecretBudgetUnreachable => {}
                Ok(Err(error)) => {
                    tasks.shutdown().await;
                    return Err(error);
                }
                Err(_) => {
                    tasks.shutdown().await;
                    return Err(Outcome::Failed.into());
                }
            }
        }
        let proof = QuorumEvidence {
            epoch: expected.epoch,
            command: expected.command,
            signers,
        };
        let online = (!proof.signers.is_empty()).then_some(&proof);
        let authorization =
            state.authorize(expected.id, expected.command, expected.release, online)?;
        Ok((authorization, proof))
    }
}

impl crate::Custodian {
    pub(crate) async fn authorize_v(
        &self,
        state: &mut VerifierState,
        command: [u8; 32],
        release: Option<ReleaseId>,
        anchor: Option<CommitProposal>,
    ) -> Result<(Authorization, QuorumEvidence)> {
        match &self.inner.verifier {
            Some(config) => {
                let request = AuthorizeRequest {
                    custodian: self.identity().custodian_key,
                    id: AuthorizationId(self.random()),
                    epoch: state.epoch(),
                    command,
                    release,
                    anchor,
                };
                let keys = self.inner.keys.clone();
                let request = self
                    .compute(move || Signed::sign(request, keys.device()))
                    .await??;
                config.client.authorize(request, state).await
            }
            None => crate::commit::authorize(
                &self.inner.keys,
                state,
                command,
                release,
                self.rng().as_mut(),
            ),
        }
    }
}

pub(crate) fn next_grant(
    grants: &mut std::collections::VecDeque<(Authorization, QuorumEvidence)>,
) -> Result<(Authorization, QuorumEvidence)> {
    grants
        .pop_front()
        .ok_or_else(|| Error::failed("protected transition lacks V authorization"))
}
