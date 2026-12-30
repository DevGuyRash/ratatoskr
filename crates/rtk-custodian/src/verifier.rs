//! Authenticated V client (§7.11 E-INV). The dedicated HTTPS role in rtkd-core uses
//! rtk-authority membership and witness policy. This client checks signed replies on ComputePool and supplies only verified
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advance_to: Option<u64>,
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
    pub(crate) client: VClient,
    pub(crate) installed: bool,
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
            installed: false,
        })
    }
}

/// Concrete HTTPS client. Endpoint identities come from the selected V-set, not from cells.
pub struct VClient {
    endpoints: Vec<VerifierEndpoint>,
    compute: Arc<ComputePool>,
    voting: tokio::sync::watch::Sender<bool>,
}
/// Marks a vote under way until it ends or is cancelled.
struct Voting<'a>(&'a tokio::sync::watch::Sender<bool>);
impl Drop for Voting<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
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
        Ok(Self {
            endpoints,
            compute,
            voting: Default::default(),
        })
    }
    /// Call the configured quorum for an already signed request. State changes only after
    /// all evidence is checked; an offline V cannot produce an authorization or a commit.
    pub async fn authorize(
        &self,
        request: Signed<AuthorizeRequest>,
        state: &mut VerifierState,
    ) -> Result<(Authorization, QuorumEvidence)> {
        self.collect(request, state, None, None, false).await
    }

    /// Wait until a vote is under way. The custodian votes only while it holds its commit
    /// lock, and each request of a vote has a deadline.
    pub(crate) async fn voting(&self) {
        // The sender lives as long as `self`.
        let _ = self.voting.subscribe().wait_for(|voting| *voting).await;
    }

    /// The vote ends with its quorum, so that a silent member delays nothing. A member left
    /// behind follows the next request by its certificate. `every` waits for all members, to
    /// say how many answer.
    pub(crate) async fn collect(
        &self,
        request: Signed<AuthorizeRequest>,
        state: &mut VerifierState,
        certificate: Option<&mut Certificate>,
        step: Option<&Signed<AuthorizeRequest>>,
        every: bool,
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
        let body = match &certificate {
            None => rtk_codec::to_vec(&request)?,
            Some(previous) => rtk_codec::to_vec(&OnlineRequest {
                request: request.clone(),
                previous: previous.to_vec(),
                step: step.cloned(),
            })?,
        };
        let expected = request.statement;
        self.voting.send_replace(true);
        let _voting = Voting(&self.voting);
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
                        let checked = vote.verify(&endpoint.key)?;
                        if checked.verifier != endpoint.principal || checked.request != expected {
                            return Err(Error::from(Outcome::EpochStale));
                        }
                        Ok(vote)
                    })?
                    .await?
            });
        }
        let mut signers = BTreeSet::new();
        let mut votes = Vec::new();
        while let Some(result) = tasks.join_next().await {
            // A malformed, mismatched, or incorrectly signed endpoint reply is
            // not a vote. It cannot veto the independent members' quorum.
            if let Ok(Ok(vote)) = result {
                signers.insert(vote.statement.verifier);
                votes.push(vote);
                if !every && signers.len() >= state.threshold() {
                    break;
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
        if let Some(previous) = certificate {
            *previous = votes;
        }
        Ok((authorization, proof))
    }
}

impl crate::Custodian {
    async fn ask_v(
        &self,
        state: &mut VerifierState,
        command: [u8; 32],
        release: Option<ReleaseId>,
        anchor: Option<CommitProposal>,
        step: Option<&Signed<AuthorizeRequest>>,
        every: bool,
    ) -> Result<(Authorization, QuorumEvidence)> {
        let config = self.inner.verifier.as_ref().ok_or(Outcome::EpochStale)?;
        let request = AuthorizeRequest {
            custodian: self.identity().custodian_key,
            id: AuthorizationId(self.random()),
            epoch: state.epoch(),
            command,
            release,
            anchor,
            advance_to: None,
        };
        let keys = self.inner.keys.clone();
        let request = self
            .compute(move || Signed::sign(request, keys.device()))
            .await??;
        let mut certificate = Vec::new();
        config
            .client
            .collect(
                request,
                state,
                config.installed.then_some(&mut certificate),
                step,
                every,
            )
            .await
    }

    pub(crate) async fn authorize_v(
        &self,
        state: &mut VerifierState,
        command: [u8; 32],
        release: Option<ReleaseId>,
        anchor: Option<CommitProposal>,
        step: Option<&Signed<AuthorizeRequest>>,
    ) -> Result<(Authorization, QuorumEvidence)> {
        match &self.inner.verifier {
            Some(_) => {
                self.ask_v(state, command, release, anchor, step, false)
                    .await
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

/// A returning V can follow a head missed during an outage only with its signed quorum.
pub type Certificate = Vec<Signed<AuthorizeVote>>;

#[derive(Serialize, Deserialize)]
pub struct OnlineRequest {
    pub request: Signed<AuthorizeRequest>,
    pub previous: Certificate,
    pub step: Option<Signed<AuthorizeRequest>>,
}

/// Public pins written by the offline installer after A3 declaration checks. The
/// configuration digest commits the declarations and release witness policy too.
#[derive(Clone, Serialize, Deserialize)]
pub struct Installation {
    pub generation: u32,
    pub configuration: [u8; 32],
    pub threshold: u8,
    pub keys: Vec<VerifyingKey>,
    pub urls: Vec<String>,
    pub ca: Vec<Vec<u8>>,
    pub internal: Vec<(String, Vec<std::net::IpAddr>)>,
    #[serde(with = "serde_bytes")]
    pub manifest: Vec<u8>,
}

pub fn principal(key: &VerifyingKey) -> PrincipalId {
    let mut id = [0; 16];
    id.copy_from_slice(&rtk_crypto::sha256(&key.to_bytes())[..16]);
    PrincipalId::from_bytes(id)
}

impl Installation {
    pub const FILE: &'static str = "verifiers.rce";
    pub fn read(directory: &std::path::Path) -> Result<Option<Self>> {
        use std::io::Read;
        let mut bytes = Vec::new();
        match rtk_crypto::private_fs::open(directory.join(Self::FILE)) {
            Ok(file) => file
                .take(4_194_305)
                .read_to_end(&mut bytes)
                .map_err(|_| Error::failed("read V pins"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::policy("private V pins")),
        };
        Ok(Some(rtk_codec::from_slice_with_limits(
            &bytes,
            rtk_codec::Limits {
                max_size: 4_194_304,
                max_depth: 16,
                max_seq_len: 4_194_304,
            },
        )?))
    }
    pub fn set(&self) -> Result<rtk_secrets::epoch::VerifierSet> {
        let members: BTreeSet<_> = self.keys.iter().map(principal).collect();
        if members.len() != self.keys.len()
            || self.keys.len() != self.urls.len()
            || self.keys.len() > 16
        {
            return Err(Outcome::PolicyDenied.into());
        }
        // Epochs compare lexicographically. Reserve the high word for the generation.
        let mut id = rtk_proto::tagged_digest(
            "ratatoskr.custodian.v-membership",
            &(
                self.generation,
                self.configuration,
                self.threshold,
                &self.keys,
            ),
        )?;
        id[..4].copy_from_slice(&self.generation.to_be_bytes());
        let set = rtk_secrets::epoch::VerifierSet {
            id: rtk_secrets::ConfigId(id),
            independent: members.clone(),
            members,
            threshold: usize::from(self.threshold),
            bootstrap: false,
        };
        set.validate()?;
        Ok(set)
    }
    pub fn client(
        &self,
        compute: Arc<ComputePool>,
        clock: Arc<dyn rtk_env::Clock>,
    ) -> Result<VerifierConfig> {
        let set = self.set()?;
        let network = rtk_net::Network::https(&self.urls, &self.ca, &self.internal, clock)?;
        let endpoints = self
            .keys
            .iter()
            .zip(&self.urls)
            .map(|(key, url)| {
                Ok(VerifierEndpoint {
                    principal: principal(key),
                    key: *key,
                    url: rtk_net::Destination::parse(url)?,
                    network: network.clone(),
                })
            })
            .collect::<Result<_>>()?;
        let mut config = VerifierConfig::new(set, endpoints, compute)?;
        config.installed = true;
        Ok(config)
    }
    pub fn load(
        directory: &std::path::Path,
        compute: Arc<ComputePool>,
        clock: Arc<dyn rtk_env::Clock>,
    ) -> Result<Option<VerifierConfig>> {
        Self::read(directory)?
            .map(|pins| pins.client(compute, clock))
            .transpose()
    }
}

impl crate::Custodian {
    /// Fresh, non-redeemable online probe. Never persists a test authorization.
    pub async fn check_verifiers(&self) -> Result<(Epoch, usize)> {
        let mut durable = self.inner.durable.lock().await;
        self.refresh_deployment(&mut durable).await?;
        if let Some(outcome) = &durable.halted {
            return Err(outcome.clone().into());
        }
        let mut state = durable.verifier.clone();
        let step = durable.step.as_ref();
        let (_, proof) = self
            .ask_v(&mut state, self.random(), None, None, step, true)
            .await?;
        Ok((durable.verifier.epoch(), proof.signers.len()))
    }
}

mod handover;
pub use handover::{Ballot, Barrier, Phase};
