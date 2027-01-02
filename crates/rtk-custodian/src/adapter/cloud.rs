//! RFC 7523 assertion exchange, with GCP service-account and Azure certificate profiles
//! (DEC-E1 queue 3). The provider key signs only custodian-built claims. Provider tokens
//! become ordinary sealed handles; the caller receives only a charged C3 phase symbol.
//!
//! Neither provider can list or revoke a token it issued, so a person decides about each one
//! (§7.11 AF5). They confirm the new token's whole policy together with a controller's grant to use
//! this key once, and the custodian checks that confirmation itself before it asks the issuer.
//! The sealed result waits under the attempt's external key, where the endpoint fetches it
//! ([`crate::settle`]) and installs it like every other created secret.
use super::schema::{AdapterManifest, assertion_exchange, fixed_error, outside};
use super::{BoundAdapter, Finish, Plan, PlanInput, StepResult};
use crate::ingest::CreationApproval;
use crate::protocol::{CreatorContext, IngestAnswer};
use crate::state::{HandleRecord, IssuedSecret};
use crate::value::SecretValue;
use crate::{Custodian, Error, PolicyBundle, Result};
use rtk_env::log::{Step, note};
use rtk_proto::{IngestOrigin, IngestRequest};
use rtk_secrets::issuance::{
    AuthorityConfinement, EmittedHandle, Intent, IssuanceAction, IssuanceProtocol, Phase,
    PolicyStep,
};
use rtk_secrets::machine::AdmittedUse;
use rtk_secrets::policy::{
    ControllerEvidence, ControllerGrantKind, Destination, ParameterRule, UseClause,
    VerifiedControllerGrant,
};
use rtk_types::{DurationMs, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// The longest an access token of either provider lives: twelve hours where a Google Cloud policy
/// extends it, 28 with Microsoft's continuous access evaluation
/// (`docs/notes/cloud-token-issuers.md`).
const LONGEST_TOKEN: DurationMs = DurationMs::from_mins(28 * 60);
/// Both providers take an assertion for an hour at most.
const ASSERTION: DurationMs = DurationMs::from_mins(60);

/// What the token endpoint answered.
enum Issued {
    Token(Zeroizing<Vec<u8>>, Timestamp),
    /// It refused the assertion (RFC 6749 §5.2), or nothing was sent to it: it issued nothing.
    Nothing,
}

/// The creating principal signs the child's complete policy before exchange. No value or
/// private signing bytes are part of this document. It is bound by content_sha256.
#[derive(Clone, Serialize, Deserialize)]
pub struct Exchange {
    pub child: IngestRequest,
    /// Who creates it, with the root its policy is signed under: each secret has its own.
    pub creator: CreatorContext,
    /// What a person confirmed for this one token. Without it nothing is issued.
    pub approval: Option<CreationApproval>,
    /// The creator's controller keys, as its endpoint knows them. A custodian that stands apart
    /// takes them from the key log instead.
    pub controllers: Vec<rtk_crypto::VerifyingKey>,
}
#[derive(Clone)]
pub struct AssertionPlan {
    profile: String,
    pin: [u8; 32],
    client: String,
    scope: String,
    kid: String,
    audience: String,
    at: Timestamp,
    exchange: Exchange,
    /// The confirmation this custodian checked ([`Custodian::issuance_ceremony`]).
    pub(crate) ceremony: Option<[u8; 32]>,
}
/// An issuance the book has started.
struct Begun {
    bundle: PolicyBundle,
    destination: rtk_net::Destination,
    targets: Option<Vec<rtk_proto::CustodianRecipient>>,
    id: rtk_secrets::IssuanceId,
    digest: [u8; 32],
    lifetime: DurationMs,
    bound: DurationMs,
}
pub(crate) struct Adapter;
impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        &assertion_exchange::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let assertion_exchange::Operation::Exchange(p) =
            assertion_exchange::Operation::parse(input.operation.name, input.params)?;
        let Destination::Origin {
            origin,
            identity_pin,
        } = &input.clause.destination
        else {
            return Err(outside());
        };
        if !input.clause.charged
            || p.token_path.contains(['?', '#', '\\'])
            || !p.token_path.starts_with('/')
            || p.token_path.starts_with("//")
        {
            return Err(outside());
        }
        let audience = format!("{}{}", origin.trim_end_matches('/'), p.token_path);
        let target = rtk_net::Destination::parse(&audience)?;
        if target.protocol() != rtk_net::Protocol::Https || target.url() != audience {
            return Err(outside());
        }
        let exchange: Exchange = rtk_codec::from_slice_with_limits(
            input.content.ok_or_else(outside)?,
            rtk_codec::Limits {
                max_size: 512 * 1024,
                max_depth: 64,
                max_seq_len: 64 * 1024,
            },
        )
        .map_err(|_| outside())?;
        if exchange.child.origin != IngestOrigin::Exchange
            || exchange.child.kind != rtk_types::SecretKind::Token
            || exchange.child.value_len != 0
        {
            return Err(outside());
        }
        let child = PolicyBundle::decode(&exchange.child.policy)?;
        child.policy.validate(input.now)?;
        if child.policy.expires > input.expires {
            return Err(outside());
        }
        Ok(Plan::Assertion(Box::new(AssertionPlan {
            profile: p.profile.as_str().to_owned(),
            pin: *identity_pin,
            client: p.client_id,
            scope: p.scope,
            kid: p.kid,
            audience,
            at: input.now,
            exchange,
            ceremony: None,
        })))
    }
    fn finish(&self, _: &PlanInput<'_>, _: StepResult<'_>) -> Result<Finish> {
        Err(fixed_error())
    }
}

fn form(fields: &[(&str, &str)]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    for (index, (key, value)) in fields.iter().enumerate() {
        if index != 0 {
            out.push(b'&');
        }
        for (index, part) in [key, value].into_iter().enumerate() {
            if index == 1 {
                out.push(b'=');
            }
            for b in part.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    out.push(b);
                } else {
                    out.extend_from_slice(format!("%{b:02X}").as_bytes());
                }
            }
        }
    }
    out
}
fn assertion(
    plan: &AssertionPlan,
    value: SecretValue,
    nonce: [u8; 16],
    lifetime: DurationMs,
) -> Result<Zeroizing<Vec<u8>>> {
    let private = rustls::pki_types::PrivateKeyDer::try_from(value.expose())
        .map_err(|_| Error::denied("RFC 7523 needs an RSA PKCS#8 key"))?;
    let now = plan.at.as_millis() / 1000;
    let expires = now
        .checked_add((lifetime.as_millis() / 1000).min(3600))
        .ok_or_else(outside)?;
    let header = if plan.profile == "azure" {
        serde_json::json!({"alg":"RS256","typ":"JWT","x5t":plan.kid})
    } else {
        serde_json::json!({"alg":"RS256","typ":"JWT","kid":plan.kid})
    };
    let claims = if plan.profile == "azure" {
        serde_json::json!({"iss":plan.client,"sub":plan.client,"aud":plan.audience,"iat":now,"nbf":now,"exp":expires,"jti":data_encoding::HEXLOWER.encode(&nonce)})
    } else {
        serde_json::json!({"iss":plan.client,"aud":plan.audience,"scope":plan.scope,"iat":now,"exp":expires})
    };
    let token = super::rs256_jwt(&private, &header, &claims)?;
    Ok(if plan.profile == "azure" {
        form(&[
            ("grant_type", "client_credentials"),
            ("client_id", &plan.client),
            ("scope", &plan.scope),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", &token),
        ])
    } else {
        form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", &token),
        ])
    })
}

impl Custodian {
    /// The person's decision about this one token (§7.11 AF5, §20.1): their separate device's
    /// confirmation of the token's whole policy, which also covers a grant by the creator's
    /// controller to issue it with this key. Returns the digest of what they confirmed.
    pub(crate) async fn issuance_ceremony(
        &self,
        plan: &AssertionPlan,
        record: &HandleRecord,
        caller: PrincipalId,
        clause: &UseClause,
        now: Timestamp,
    ) -> Result<[u8; 32]> {
        let policy = &record.bundle.policy;
        let creator = &plan.exchange.creator;
        let child = PolicyBundle::decode(&plan.exchange.child.policy)?;
        // The new secret is made in the creator's name, so nobody else asks for one.
        if caller != policy.creator || creator.principal != caller {
            return Err(Error::policy("only the key's creator issues with it"));
        }
        // The grant below names the key's generation, and that names one account and one scope: the
        // person who read the grant knows which.
        if clause.parameters.iter().any(|(name, rule)| {
            name != "content_sha256"
                && !matches!(rule, ParameterRule::Enumeration(values) if values.len() == 1)
        }) {
            return Err(Error::policy(
                "an issuing key names one account and one scope",
            ));
        }
        self.check_request(creator, &plan.exchange.child, &child)?;
        let approval = plan
            .exchange
            .approval
            .as_ref()
            .ok_or_else(|| Error::from(Outcome::CeremonyRequired))?;
        let confirmed = self.confirmed_creation(creator, &child.policy, approval)?;
        let touch = crate::named::touches(confirmed);
        if (touch || self.stands_apart())
            && confirmed.proposal != crate::ingest::proposal_id(&child.policy)?
        {
            return Err(Outcome::CeremonyRequired.into());
        }
        let controllers = if touch {
            self.touching_person(
                caller,
                confirmed,
                &approval.device_key,
                &approval.delivery.named,
            )
            .await?
            .controllers
        } else if confirmed.channel != rtk_proto::CeremonyChannel::SeparateDevice {
            return Err(Outcome::SeparationRequired.into());
        } else if self.stands_apart() {
            let evidence = approval
                .delivery
                .named
                .iter()
                .find(|evidence| evidence.named.statement.device == confirmed.device);
            let admitted = self
                .inner
                .import_device
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .filter(|pin| pin.principal == caller);
            self.deciding_device(
                caller,
                confirmed.device,
                &approval.device_key,
                evidence,
                admitted.as_ref(),
            )
            .await?
            .controllers
        } else {
            plan.exchange
                .controllers
                .iter()
                .copied()
                .map(rtk_proto::KeyMaterial::Ed25519)
                .collect()
        };
        let granted = approval.grants.iter().any(|grant| {
            grant.covers(&child.policy)
                && controllers.iter().any(|key| {
                    (touch || matches!(key, rtk_proto::KeyMaterial::Ed25519(_)))
                        && VerifiedControllerGrant::verify(
                            grant,
                            // What `confirmed_creation` just established for everything in `grants`.
                            &ControllerEvidence {
                                creator: caller,
                                key: key.clone(),
                                human: true,
                                separation: if touch {
                                    rtk_types::ControllerSeparation::Cc2
                                } else {
                                    rtk_types::ControllerSeparation::Cc1
                                },
                                user_verified: true,
                                ceremony_completed: true,
                            },
                            now,
                        )
                        .is_ok_and(|grant| {
                            grant.permits(ControllerGrantKind::Issue, policy, caller, clause, now)
                        })
                })
        });
        if !granted {
            return Err(Outcome::CeremonyRequired.into());
        }
        Ok(confirmed.rendered.0)
    }

    /// Everything that is settled before the issuer hears of it, and the entry in the issuance
    /// book that says it is about to.
    async fn begin_issuance(
        &self,
        plan: &AssertionPlan,
        record: &HandleRecord,
        admitted: &AdmittedUse,
    ) -> Result<Begun> {
        let now = self.now();
        let Exchange {
            child,
            creator,
            approval,
            ..
        } = &plan.exchange;
        let bundle = PolicyBundle::decode(&child.policy)?;
        self.inner.designations.require_signed(&bundle.policy)?;
        // The issuer must return the requested scope or omit it. Do not ask
        // for a credential whose signed child policy lacks the required floor.
        let destination = rtk_net::Destination::parse(&plan.audience)?;
        if self.inner.designations.unsigned_minting_scope(
            destination.origin(),
            &plan.scope,
            &bundle.policy.evidence,
        ) {
            return Err(Error::policy(
                "minting scope outside the signed child policy",
            ));
        }
        if bundle.policy.handle == record.bundle.policy.handle
            || bundle.policy.lineage == record.lineage
            // Nothing else could be sealed under this version, so ask for no token either.
            || self
                .read(|state, _| {
                    Ok(state
                        .registry
                        .version(crate::ingest::version_id(
                            bundle.policy.handle,
                            bundle.policy.generation,
                        ))
                        .is_some())
                })
                .await?
        {
            return Err(outside());
        }
        // Whom it is sealed to is settled before anything is issued.
        let targets = self
            .creation_targets(creator, child, approval.as_ref())
            .await?;
        let bound = self.inner.bounds.gate_minted_authority_lifetime();
        let lifetime = bound
            .min(ASSERTION)
            .min(record.bundle.policy.expires.saturating_since(now));
        if lifetime == DurationMs::ZERO {
            return Err(Outcome::PolicyInputStale.into());
        }
        let id = rtk_secrets::IssuanceId(admitted.release().0);
        let issuer = plan.audience.clone();
        let digest = record.bundle.policy.digest()?;
        let protocol = IssuanceProtocol {
            issuer: issuer.clone(),
            initial: "new".into(),
            states: BTreeSet::from(["new".into(), "sealed".into()]),
            terminal: BTreeSet::from(["sealed".into()]),
            transitions: BTreeMap::from([(("new".into(), "exchange".into()), "sealed".into())]),
            emitted_types: BTreeSet::from(["access-token".into()]),
            retrieval_operations: BTreeSet::from(["exchange".into()]),
            enumerable: false,
            idempotency: false,
            issuer_supports_expiry: true,
            revocable_with_evidence: false,
            scope_confined: true,
            authority_lifetime: Some(bound),
            longest_lifetime: Some(LONGEST_TOKEN),
        };
        // The creator-signed, named account and scope are authority inputs. An issuer that cannot
        // list what it issued also needs a person's decision, which the book takes only once.
        let confinement = AuthorityConfinement {
            classified: true,
            sidecar_generated_authenticators: true,
            authority_parameters_sidecar_bound: true,
            external_principal_in_named_set: true,
            human_ceremony: plan.ceremony,
            issuer_scope_within_operation_set: true,
        };
        self.transact(|txn, _| {
            txn.issuance_mut().book.start(
                Intent {
                    instance: id,
                    issuer: issuer.clone(),
                    idempotency_key: None,
                    lineage: record.lineage,
                },
                protocol.clone(),
                admitted,
                &confinement,
                digest,
                now,
            )?;
            if txn
                .issuance_mut()
                .book
                .step(id, "exchange", PolicyStep::Fresh, digest)?
                != IssuanceAction::Execute("exchange".into())
            {
                return Err(outside());
            }
            Ok(())
        })
        .await?;
        Ok(Begun {
            bundle,
            destination,
            targets,
            id,
            digest,
            lifetime,
            bound,
        })
    }

    pub(crate) async fn execute_assertion(
        &self,
        plan: &AssertionPlan,
        record: &HandleRecord,
        admitted: &AdmittedUse,
        value: &SecretValue,
        attempt: Option<[u8; 32]>,
    ) -> Result<Phase> {
        let Begun {
            bundle,
            destination,
            targets,
            id,
            digest,
            lifetime,
            bound,
        } = match self.begin_issuance(plan, record, admitted).await {
            Ok(begun) => begun,
            Err(error) => {
                // The issuer was not asked, so there is no doubt about what it issued.
                note!(
                    Warn,
                    Step::Custodian,
                    "a token was refused before its issuer was asked",
                    outcome = error.outcome
                );
                return Ok(Phase::Rejected);
            }
        };
        let Exchange { child, creator, .. } = &plan.exchange;
        rtk_env::failpoint!("custodian.issuance.after_intent")?;
        let issued = self.assertion_token(plan, value, lifetime, bound).await;
        let (token, expires) = match issued {
            Ok(Issued::Token(token, expires)) => (token, expires),
            Ok(Issued::Nothing) => {
                return self
                    .transact(|txn, _| txn.issuance_mut().book.rejected(id).map_err(Error::from))
                    .await;
            }
            Err(error) => {
                self.transact(|txn, _| {
                    txn.issuance_mut()
                        .book
                        .unknown_outcome(id)
                        .map_err(Error::from)
                })
                .await?;
                return Err(error);
            }
        };
        // The child's signed lifetime must fit what the issuer actually granted.
        if bundle.policy.expires > expires {
            self.transact(|txn, _| {
                txn.issuance_mut()
                    .book
                    .unknown_outcome(id)
                    .map_err(Error::from)
            })
            .await?;
            return Err(Error::denied("child policy exceeds issuer expiry"));
        }
        let entropy = crate::entropy::estimate_kind(&token, rtk_types::SecretKind::Token);
        let created = self
            .create_from(
                creator,
                creator.principal,
                child.clone(),
                targets,
                SecretValue::new(token),
                Some(entropy),
                true,
                Some(expires),
                vec!["the issuer and the custodian, and nothing on the agent's side".into()],
            )
            .await;
        let answer = match created {
            Ok(answer @ IngestAnswer::Sealed { .. }) => answer,
            // The issuer issued it, and nobody holds it.
            refused => {
                self.transact(|txn, _| {
                    txn.issuance_mut()
                        .book
                        .unknown_outcome(id)
                        .map_err(Error::from)
                })
                .await?;
                return Err(refused
                    .err()
                    .unwrap_or_else(|| Error::failed("issuer result did not seal")));
            }
        };
        let IngestAnswer::Sealed { payload, .. } = &answer else {
            return Err(Error::failed("issuer result did not seal"));
        };
        let sealed = rtk_codec::to_vec(&answer)?;
        let handle = payload.handle.id();
        let aborted = self
            .transact(|txn, _| {
                let current = txn
                    .handle(&record.bundle.policy.handle)
                    .ok_or_else(outside)?;
                let aborted = current.revoked || current.bundle.policy.digest()? != digest;
                let emitted = vec![EmittedHandle {
                    id: crate::custodian::issued_authority(&handle)?,
                    declared_type: Some("access-token".into()),
                    authority: true,
                    issuer_expires: Some(expires),
                    confirmed_revoked: false,
                }];
                txn.put_issuer_scope(
                    crate::ingest::version_id(handle, bundle.policy.generation),
                    crate::state::IssuerScope::new(destination.origin(), &plan.scope, None),
                );
                let state = txn.issuance_mut();
                // A signing key that itself came out of an exchange joins the new token's closure.
                let parent = crate::custodian::issued_authority(&record.bundle.policy.handle)?;
                let consumed: Vec<_> = state
                    .book
                    .targets_closure(parent)
                    .then_some(parent)
                    .into_iter()
                    .collect();
                if aborted {
                    state
                        .book
                        .step(id, "exchange", PolicyStep::RevokedOrNarrowed, digest)?;
                    state
                        .book
                        .seal_during_abort(id, emitted, &consumed, self.now())?;
                    state.book.abort_completed(id, true)?;
                } else {
                    state.book.complete(id, emitted, &consumed, self.now())?;
                }
                if aborted {
                    state.quarantined.insert(
                        handle,
                        IssuedSecret {
                            payload: payload.clone(),
                            parent: record.bundle.policy.handle,
                        },
                    );
                } else if let Some(binding) = attempt.as_ref().and_then(|key| txn.attempt_mut(key))
                {
                    // It is kept with what the book says of it, so a lost answer can be fetched.
                    binding.created = Some(serde_bytes::ByteBuf::from(sealed.clone()));
                }
                Ok(aborted)
            })
            .await?;
        rtk_env::failpoint!("custodian.issuance.after_seal")?;
        Ok(if aborted {
            Phase::IssuanceAborted
        } else {
            Phase::Ready
        })
    }

    async fn assertion_token(
        &self,
        plan: &AssertionPlan,
        value: &SecretValue,
        lifetime: DurationMs,
        bound: DurationMs,
    ) -> Result<Issued> {
        let owned = SecretValue::new(Zeroizing::new(value.expose().to_vec()));
        let signed_plan = plan.clone();
        let nonce = self.random();
        let body = self
            .compute(move || assertion(&signed_plan, owned, nonce, lifetime))
            .await??;
        let network = self
            .network(Some(plan.pin))
            .ok_or_else(|| Error::from(Outcome::CapabilityAbsent))?;
        let mut request = rtk_net::HttpRequest::new(
            http::Method::POST,
            rtk_net::Destination::parse(&plan.audience)?,
            body,
        );
        request.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        let progress = rtk_net::SendProgress::default();
        let response = match network
            .send(request, rtk_net::Limits::default(), progress.clone())
            .await
        {
            Ok(response) => response,
            Err(error) if error.is_pre_send() && !progress.first_byte_written() => {
                return Ok(Issued::Nothing);
            }
            Err(_) => return Err(Error::unknown("assertion exchange outcome")),
        };
        rtk_env::failpoint!("custodian.issuance.after_call")?;
        if matches!(
            response.status,
            http::StatusCode::BAD_REQUEST | http::StatusCode::UNAUTHORIZED
        ) {
            return Ok(Issued::Nothing);
        }
        if !response.status.is_success() {
            return Err(fixed_error());
        }
        let token = crate::issuer::decode(&response.body)?;
        let expires_in = token.expires_in.ok_or_else(fixed_error)?;
        if !token
            .token_type
            .as_ref()
            .is_some_and(|t| t.eq_ignore_ascii_case("Bearer"))
            || expires_in == 0
            || expires_in > bound.as_millis() / 1000
            || token
                .scope
                .as_ref()
                .is_some_and(|s| s.as_str() != plan.scope)
            || token
                .ext_expires_in
                .is_some_and(|s| s > bound.as_millis() / 1000)
        {
            return Err(fixed_error());
        }
        let expires = plan.at.saturating_add(DurationMs::from_secs(expires_in));
        Ok(Issued::Token(
            Zeroizing::new(token.value.as_bytes().to_vec()),
            expires,
        ))
    }
}
