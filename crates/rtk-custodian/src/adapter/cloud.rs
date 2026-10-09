//! RFC 7523 assertion exchange, with GCP service-account and Azure certificate profiles
//! (DEC-E1 queue 3). The provider key signs only custodian-built claims. Provider tokens
//! become ordinary sealed handles; the caller receives only a charged C3 phase symbol.
use super::schema::{AdapterManifest, assertion_exchange, fixed_error, outside};
use super::{BoundAdapter, Finish, Plan, PlanInput, StepResult};
use crate::protocol::{CreatorContext, IngestAnswer, ValueSource};
use crate::state::{HandleRecord, IssuedSecret};
use crate::value::SecretValue;
use crate::{Custodian, Error, PolicyBundle, Result};
use rtk_proto::{IngestOrigin, IngestRequest};
use rtk_secrets::issuance::{
    AuthorityConfinement, EmittedHandle, Intent, IssuanceAction, IssuanceProtocol, Phase,
    PolicyStep,
};
use rtk_secrets::machine::AdmittedUse;
use rtk_secrets::policy::Destination;
use rtk_types::{DurationMs, Outcome, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

/// The creating principal signs the child's complete policy before exchange. No value or
/// private signing bytes are part of this document. It is bound by content_sha256.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Exchange {
    pub child: IngestRequest,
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
    child: IngestRequest,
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
                max_size: 65536,
                max_depth: 32,
                max_seq_len: 16384,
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
        if child.policy.expires > input.expires
            || child.policy.acknowledgments.same_host_custody
            || child.policy.reveal != rtk_secrets::policy::Reveal::Never
        {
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
            child: exchange.child,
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
    let private = rustls::pki_types::PrivateKeyDer::try_from(value.expose().to_vec())
        .map_err(|_| Error::denied("RFC 7523 needs an RSA PKCS#8 key"))?;
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&private)
        .map_err(|_| Error::denied("RFC 7523 key format"))?;
    let signer = key
        .choose_scheme(&[rustls::SignatureScheme::RSA_PKCS1_SHA256])
        .ok_or_else(|| Error::from(Outcome::CapabilityAbsent))?;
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
    let mut token = Zeroizing::new(format!(
        "{}.{}",
        data_encoding::BASE64URL_NOPAD.encode(&serde_json::to_vec(&header).map_err(|_| outside())?),
        data_encoding::BASE64URL_NOPAD.encode(&serde_json::to_vec(&claims).map_err(|_| outside())?)
    ));
    let signature = Zeroizing::new(
        signer
            .sign(token.as_bytes())
            .map_err(|_| Error::failed("RFC 7523 signing"))?,
    );
    token.push('.');
    token.push_str(&data_encoding::BASE64URL_NOPAD.encode(&signature));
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

// Deserializable only inside the custodian, never Debug/Display/Serialize. Drop scrubs every
// credential-bearing field. Unknown response members are refused; no raw response is released.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenResponse {
    #[serde(deserialize_with = "secret_string")]
    access_token: Zeroizing<String>,
    token_type: String,
    expires_in: u64,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    ext_expires_in: Option<u64>,
}
fn secret_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

impl Custodian {
    pub(crate) async fn execute_assertion(
        &self,
        plan: &AssertionPlan,
        record: &HandleRecord,
        admitted: &AdmittedUse,
        value: &SecretValue,
    ) -> Result<Phase> {
        let now = self.now();
        let bundle = PolicyBundle::decode(&plan.child.policy)?;
        if bundle.policy.creator != record.bundle.policy.creator
            || bundle.policy.recipients != record.bundle.policy.recipients
            || bundle.policy.handle == record.bundle.policy.handle
            || bundle.policy.lineage == record.lineage
            || bundle.policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced
        {
            return Err(outside());
        }
        rtk_policy::CapabilityToken::from_bytes(bundle.token.clone())?
            .revocation_ids(record.creator_root)?;
        if plan
            .child
            .recipients
            .iter()
            .any(|r| r.custodian_key != self.identity().custodian_key)
        {
            return Err(outside());
        }
        let lifetime = self
            .inner
            .gate_minted_lifetime
            .min(DurationMs::from_secs(3600))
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
            authority_lifetime: Some(lifetime),
        };
        // The creator-signed, named account and scope are authority inputs. A non-enumerable
        // issuer additionally requires a real controller ceremony, supplied by the gate.
        let confinement = AuthorityConfinement {
            classified: true,
            sidecar_generated_authenticators: true,
            authority_parameters_sidecar_bound: true,
            external_principal_in_named_set: true,
            human_ceremony: true,
            issuer_scope_within_operation_set: true,
        };
        self.transact(|txn, _| {
            txn.issuance_mut().book.start(
                Intent {
                    instance: id,
                    issuer,
                    idempotency_key: None,
                    lineage: record.lineage,
                },
                protocol,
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
        rtk_env::failpoint!("custodian.issuance.after_intent")?;
        let issued = self.assertion_token(plan, value, lifetime).await;
        let (token, expires) = match issued {
            Ok(result) => result,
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
        let creator = CreatorContext {
            principal: record.bundle.policy.creator,
            root: record.creator_root,
            source: ValueSource::Stdin,
            unconfined_same_user_agent: false,
        };
        let entropy = crate::entropy::estimate_kind(&token, rtk_types::SecretKind::Token);
        let answer = self
            .create(
                &creator,
                plan.child.clone(),
                SecretValue::new(token),
                Some(entropy),
                true,
                Some(expires),
                vec!["issuer and custodian only".into()],
            )
            .await?;
        let IngestAnswer::Sealed { payload, .. } = answer else {
            return Err(Error::failed("issuer result did not seal"));
        };
        let handle = payload.handle.id();
        let aborted = self
            .transact(|txn, _| {
                let current = txn
                    .handle(&record.bundle.policy.handle)
                    .ok_or_else(outside)?;
                let aborted = current.revoked || current.bundle.policy.digest()? != digest;
                let emitted = vec![EmittedHandle {
                    id: rtk_secrets::AuthorityHandleId(rtk_proto::tagged_digest(
                        "ratatoskr.secret.issued-authority",
                        &handle,
                    )?),
                    declared_type: Some("access-token".into()),
                    authority: true,
                    issuer_expires: Some(expires),
                    confirmed_revoked: false,
                }];
                let state = txn.issuance_mut();
                if aborted {
                    state
                        .book
                        .step(id, "exchange", PolicyStep::RevokedOrNarrowed, digest)?;
                    state.book.seal_during_abort(id, emitted, &[], self.now())?;
                    state.book.abort_completed(id, true)?;
                } else {
                    state.book.complete(id, emitted, &[], self.now())?;
                }
                state.pending.insert(
                    handle,
                    IssuedSecret {
                        payload,
                        parent: record.bundle.policy.handle,
                        parent_policy: digest,
                        creator_root: record.creator_root,
                        space: plan.child.space,
                        aborted,
                    },
                );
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
    ) -> Result<(Zeroizing<Vec<u8>>, Timestamp)> {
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
        let response = network
            .send(
                request,
                rtk_net::Limits::default(),
                rtk_net::SendProgress::default(),
            )
            .await
            .map_err(|_| Error::unknown("assertion exchange outcome"))?;
        rtk_env::failpoint!("custodian.issuance.after_call")?;
        if !response.status.is_success() {
            return Err(fixed_error());
        }
        let token: TokenResponse =
            serde_json::from_slice(&response.body).map_err(|_| fixed_error())?;
        if token.access_token.is_empty()
            || token.access_token.len() > 16384
            || !token.token_type.eq_ignore_ascii_case("Bearer")
            || token.expires_in == 0
            || token.expires_in > lifetime.as_millis() / 1000
            || token.scope.as_ref().is_some_and(|s| s != &plan.scope)
            || token
                .ext_expires_in
                .is_some_and(|s| s > lifetime.as_millis() / 1000)
        {
            return Err(fixed_error());
        }
        let expires = plan
            .at
            .saturating_add(DurationMs::from_secs(token.expires_in));
        Ok((
            Zeroizing::new(token.access_token.as_bytes().to_vec()),
            expires,
        ))
    }
}
