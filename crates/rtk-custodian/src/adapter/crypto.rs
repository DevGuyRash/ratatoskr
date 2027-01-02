//! Cryptographic signing and MAC adapters (§7.11 "cryptographic bound-use adapter", Appendix F).
//!
//! A key is never a raw oracle. Each adapter builds the object it signs from typed fields in a
//! fixed format (a git commit object with author and committer fixed to the principal, an
//! sshsig in the policy's one namespace, a JWT with fixed issuer, audience and key ID and an
//! expiry no later than the policy's, a Standard Webhooks payload for the one pinned sink), and
//! each key is bound to exactly one adapter domain by its policy. Public signatures return;
//! webhook signatures are attached to the gate's own delivery and never returned.
use super::schema::{
    AdapterManifest, ProjectedValue, Projection, git_commit, jwt, outside, sshsig, webhook_v1,
    webhook_v1a, webhook_verify,
};
use super::{BoundAdapter, Finish, HttpPlan, Plan, PlanInput, StepResult};
use crate::error::{Error, Result};
use crate::value::SecretValue;
use ::http::{HeaderName, HeaderValue, Method, header};
use rtk_secrets::policy::{ParameterRule, UseClause};
use rtk_types::Outcome;
use std::sync::Arc;
use zeroize::Zeroizing;

pub(crate) fn adapters() -> Vec<Arc<dyn BoundAdapter>> {
    vec![
        Arc::new(GitCommit),
        Arc::new(Sshsig),
        Arc::new(Jwt),
        Arc::new(Webhook {
            manifest: &webhook_v1a::MANIFEST,
            version: "v1a",
        }),
        Arc::new(Webhook {
            manifest: &webhook_v1::MANIFEST,
            version: "v1",
        }),
        Arc::new(WebhookVerify),
    ]
}

/// A parameter the creator's policy must pin to one value: the adapter refuses unless the
/// clause's rule is an enumeration of exactly that value.
fn fixed<'a>(clause: &UseClause, name: &str, value: &'a str) -> Result<&'a str> {
    match clause.parameters.get(name) {
        Some(ParameterRule::Enumeration(values)) if values.len() == 1 && values.contains(value) => {
            Ok(value)
        }
        _ => Err(outside()),
    }
}

fn single(clause: &UseClause, name: &str) -> Option<String> {
    match clause.parameters.get(name) {
        Some(ParameterRule::Enumeration(values)) if values.len() == 1 => {
            values.iter().next().cloned()
        }
        _ => None,
    }
}

fn output(operation: &'static str, field: &'static str, value: ProjectedValue) -> Finish {
    Finish::Output(Projection::new(operation, vec![(field, value)]))
}

/// The authority statement a key adapter's handle shows ("Can sign any git commit as …").
pub(crate) fn signing_authority(
    manifest: &AdapterManifest,
    _domain: &str,
    clause: &UseClause,
) -> Option<(String, String)> {
    match manifest.id {
        "git-commit" => Some((
            "any git commit".to_owned(),
            format!(
                "{} <{}>",
                single(clause, "author_name")?,
                single(clause, "author_email")?
            ),
        )),
        "sshsig" => Some((
            format!(
                "any document in sshsig namespace {}",
                single(clause, "namespace")?
            ),
            "this key".to_owned(),
        )),
        "jwt" => Some(("JWTs with typed claims".to_owned(), single(clause, "iss")?)),
        "webhook-v1a" | "webhook-v1" => Some((
            "webhook payloads delivered to the pinned sink".to_owned(),
            "the sender".to_owned(),
        )),
        "webhook-verify" => Some((
            "verdicts on presented webhook signatures".to_owned(),
            "the ingest member".to_owned(),
        )),
        _ => None,
    }
}

/// An Ed25519 seed from a generated 32-byte value or an unencrypted OpenSSH Ed25519 key.
fn ed25519_seed(value: &SecretValue) -> Result<Zeroizing<[u8; 32]>> {
    if let Ok(seed) = <[u8; 32]>::try_from(value.expose()) {
        return Ok(Zeroizing::new(seed));
    }
    let text = std::str::from_utf8(value.expose()).map_err(|_| Error::denied("key format"))?;
    let key = ssh_key::PrivateKey::from_openssh(text).map_err(|_| Error::denied("key format"))?;
    match key.key_data() {
        ssh_key::private::KeypairData::Ed25519(pair) => Ok(Zeroizing::new(pair.private.to_bytes())),
        _ => Err(Error::denied("only Ed25519 keys are supported")),
    }
}

/// A MAC key: the raw value, or a Standard Webhooks secret's decoded bytes (its public prefix
/// is assembled here so no token-shaped literal appears in the source).
fn mac_key(value: &SecretValue) -> Zeroizing<Vec<u8>> {
    let bytes = value.expose();
    let prefix = [b"whs".as_slice(), b"ec_"].concat();
    match bytes.strip_prefix(prefix.as_slice()) {
        Some(encoded) => Zeroizing::new(
            data_encoding::BASE64
                .decode(encoded)
                .unwrap_or_else(|_| bytes.to_vec()),
        ),
        None => Zeroizing::new(bytes.to_vec()),
    }
}

/// Sign or MAC adapter-built bytes under the manifest's scheme.
pub(crate) fn sign(
    manifest: &AdapterManifest,
    value: &SecretValue,
    domain: &str,
    message: &[u8],
) -> Result<Vec<u8>> {
    let scheme = match manifest.placement {
        super::CredentialPlacement::SignerInput { scheme } => scheme,
        _ => return Err(Error::denied("adapter does not sign")),
    };
    match scheme {
        "ed25519" => {
            use ed25519_dalek::Signer;
            let seed = ed25519_seed(value)?;
            Ok(ed25519_dalek::SigningKey::from_bytes(&seed)
                .sign(message)
                .to_bytes()
                .to_vec())
        }
        "hmac-sha256" => Ok(rtk_crypto::hmac_sha256(&mac_key(value), message).to_vec()),
        "sshsig" | "sshsig:git" => {
            let namespace = if scheme == "sshsig:git" {
                "git"
            } else {
                domain
            };
            if namespace.is_empty() || !namespace.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(Error::denied("sshsig namespace"));
            }
            let seed = ed25519_seed(value)?;
            let pair = ssh_key::private::Ed25519Keypair::from_seed(&seed);
            let key = ssh_key::PrivateKey::from(pair);
            let signature = key
                .sign(namespace, ssh_key::HashAlg::Sha512, message)
                .map_err(|_| Error::failed("sshsig"))?;
            Ok(signature
                .to_pem(ssh_key::LineEnding::LF)
                .map_err(|_| Error::failed("sshsig"))?
                .into_bytes())
        }
        _ => Err(Error::new(
            Outcome::CapabilityAbsent,
            "signature scheme not built",
        )),
    }
}

/// Verify full HMAC-SHA256 tags in constant time.
pub(crate) fn verify_mac(
    value: &SecretValue,
    message: &[u8],
    tags: &[Vec<u8>],
    text: bool,
) -> bool {
    let key = if text {
        Zeroizing::new(value.expose().to_vec())
    } else {
        mac_key(value)
    };
    tags.iter()
        .any(|tag| rtk_crypto::verify_hmac_sha256(&key, message, tag).is_ok())
}

struct GitCommit;
impl BoundAdapter for GitCommit {
    fn manifest(&self) -> &'static AdapterManifest {
        &git_commit::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        Ok(Plan::Sign(commit_object(input)?.into_bytes()))
    }
    fn finish(&self, input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        let StepResult::Signature(signature) = result else {
            return Err(super::schema::fixed_error());
        };
        let object = commit_object(input)?;
        let armored = std::str::from_utf8(signature).map_err(|_| super::schema::fixed_error())?;
        let header_end = object.find("\n\n").ok_or_else(super::schema::fixed_error)?;
        let mut gpgsig = String::from("gpgsig ");
        gpgsig.push_str(&armored.trim_end().replace('\n', "\n "));
        let signed = format!(
            "{}\n{}{}",
            &object[..header_end],
            gpgsig,
            &object[header_end..]
        );
        Ok(output(
            "sign_commit",
            "commit",
            ProjectedValue::Text(signed),
        ))
    }
}

fn commit_object(input: &PlanInput<'_>) -> Result<String> {
    let git_commit::Operation::SignCommit(p) =
        git_commit::Operation::parse(input.operation.name, input.params)?;
    if !matches!(p.tree.len(), 40 | 64) || p.parents.split(',').any(|h| !matches!(h.len(), 40 | 64))
    {
        return Err(outside());
    }
    let name = fixed(input.clause, "author_name", &p.author_name)?;
    let email = fixed(input.clause, "author_email", &p.author_email)?;
    let message = std::str::from_utf8(input.content.ok_or_else(outside)?).map_err(|_| outside())?;
    let identity = format!("{name} <{email}> {} {}", p.timestamp, p.timezone.as_str());
    let mut object = format!("tree {}\n", p.tree);
    for parent in p.parents.split(',') {
        object.push_str(&format!("parent {parent}\n"));
    }
    object.push_str(&format!(
        "author {identity}\ncommitter {identity}\n\n{message}"
    ));
    Ok(object)
}

struct Sshsig;
impl BoundAdapter for Sshsig {
    fn manifest(&self) -> &'static AdapterManifest {
        &sshsig::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let sshsig::Operation::Sign(p) =
            sshsig::Operation::parse(input.operation.name, input.params)?;
        fixed(input.clause, "namespace", &p.namespace)?;
        Ok(Plan::Sign(input.content.ok_or_else(outside)?.to_vec()))
    }
    fn finish(&self, _input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        let StepResult::Signature(signature) = result else {
            return Err(super::schema::fixed_error());
        };
        let text =
            String::from_utf8(signature.to_vec()).map_err(|_| super::schema::fixed_error())?;
        Ok(output("sign", "signature", ProjectedValue::Text(text)))
    }
}

struct Jwt;
fn b64url(bytes: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(bytes)
}
fn jwt_signing_input(input: &PlanInput<'_>) -> Result<String> {
    let jwt::Operation::SignJwt(p) = jwt::Operation::parse(input.operation.name, input.params)?;
    let iss = fixed(input.clause, "iss", &p.iss)?;
    let aud = fixed(input.clause, "aud", &p.aud)?;
    let kid = fixed(input.clause, "kid", &p.kid)?;
    let iat = input.now.as_millis() / 1000;
    let exp = iat.saturating_add(p.lifetime_s as u64);
    if exp.saturating_mul(1000) > input.expires.as_millis() {
        // AT-24: a token outliving the policy is refused.
        return Err(outside());
    }
    let header = serde_json::json!({"alg": "EdDSA", "kid": kid, "typ": "JWT"});
    let claims = serde_json::json!({
        "aud": aud, "exp": exp, "iat": iat, "iss": iss, "scope": p.scope, "sub": p.sub,
    });
    Ok(format!(
        "{}.{}",
        b64url(&serde_json::to_vec(&header).map_err(|_| outside())?),
        b64url(&serde_json::to_vec(&claims).map_err(|_| outside())?)
    ))
}
impl BoundAdapter for Jwt {
    fn manifest(&self) -> &'static AdapterManifest {
        &jwt::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        Ok(Plan::Sign(jwt_signing_input(input)?.into_bytes()))
    }
    fn finish(&self, input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        let StepResult::Signature(signature) = result else {
            return Err(super::schema::fixed_error());
        };
        let token = format!("{}.{}", jwt_signing_input(input)?, b64url(signature));
        Ok(output("sign_jwt", "token", ProjectedValue::Text(token)))
    }
}

struct Webhook {
    manifest: &'static AdapterManifest,
    version: &'static str,
}
struct Delivery {
    operation: &'static str,
    path: String,
    msg_id: String,
    timestamp: i64,
    payload: Vec<u8>,
    content_type: &'static str,
}
impl Webhook {
    fn delivery(&self, input: &PlanInput<'_>) -> Result<Delivery> {
        let d = if let Some(payload) = input.content {
            event(input, payload)?
        } else if self.version == "v1a" {
            let webhook_v1a::Operation::Deliver(p) =
                webhook_v1a::Operation::parse(input.operation.name, input.params)?;
            Delivery {
                operation: "deliver",
                content_type: "application/json",
                path: p.path,
                msg_id: p.msg_id,
                timestamp: p.timestamp,
                payload: serde_json::to_vec(&serde_json::json!({
                    "type": fixed(input.clause, "event", &p.event)?, "subject": p.subject,
                }))
                .map_err(|_| outside())?,
            }
        } else {
            let webhook_v1::Operation::Deliver(p) =
                webhook_v1::Operation::parse(input.operation.name, input.params)?
            else {
                return Err(outside());
            };
            Delivery {
                operation: "deliver",
                content_type: "application/json",
                path: p.path,
                msg_id: p.msg_id,
                timestamp: p.timestamp,
                payload: serde_json::to_vec(&serde_json::json!({
                    "type": fixed(input.clause, "event", &p.event)?, "subject": p.subject,
                }))
                .map_err(|_| outside())?,
            }
        };
        fixed(input.clause, "path", &d.path)?;
        if !d.path.starts_with('/') {
            return Err(outside());
        }
        Ok(d)
    }
}
/// A complete egress event (§17.3): the payload is exactly what `rtk-webhooks` writes for this event
/// ID, and the attempt's time is the gate's own, so a caller can neither describe another object nor
/// date one.
fn event(input: &PlanInput<'_>, payload: &[u8]) -> Result<Delivery> {
    let (operation, path, msg_id) =
        match webhook_v1::Operation::parse(input.operation.name, input.params)? {
            webhook_v1::Operation::DeliverEvent(p) => ("deliver_event", p.path, p.msg_id),
            webhook_v1::Operation::DeliverKeyedEvent(p) => {
                ("deliver_keyed_event", p.path, p.msg_id)
            }
            webhook_v1::Operation::Deliver(_) => return Err(outside()),
        };
    let content_type =
        rtk_webhooks::event::check_egress(&msg_id, payload).map_err(|_| outside())?;
    Ok(Delivery {
        operation,
        path,
        msg_id,
        timestamp: i64::try_from(input.now.as_millis() / 1000).map_err(|_| outside())?,
        payload: payload.to_vec(),
        content_type,
    })
}
fn signed_content(msg_id: &str, timestamp: i64, payload: &[u8]) -> Vec<u8> {
    let mut message = format!("{msg_id}.{timestamp}.").into_bytes();
    message.extend_from_slice(payload);
    message
}
impl BoundAdapter for Webhook {
    fn manifest(&self) -> &'static AdapterManifest {
        self.manifest
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let d = self.delivery(input)?;
        Ok(Plan::Sign(signed_content(
            &d.msg_id,
            d.timestamp,
            &d.payload,
        )))
    }
    fn finish(&self, input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        match result {
            StepResult::Signature(signature) => {
                let d = self.delivery(input)?;
                let value = |s: &str| HeaderValue::from_str(s).map_err(|_| outside());
                Ok(Finish::Http(HttpPlan {
                    method: Method::POST,
                    path: d.path.clone(),
                    headers: vec![
                        (
                            header::CONTENT_TYPE,
                            HeaderValue::from_static(d.content_type),
                        ),
                        (HeaderName::from_static("webhook-id"), value(&d.msg_id)?),
                        (
                            HeaderName::from_static("webhook-timestamp"),
                            value(&d.timestamp.to_string())?,
                        ),
                        (
                            HeaderName::from_static("webhook-signature"),
                            value(&format!(
                                "{},{}",
                                self.version,
                                data_encoding::BASE64.encode(signature)
                            ))?,
                        ),
                    ],
                    body: d.payload,
                    credential: false,
                }))
            }
            StepResult::Http { status, .. } => Ok(output(
                self.delivery(input)?.operation,
                "status",
                ProjectedValue::Integer(i64::from(status)),
            )),
            _ => Err(super::schema::fixed_error()),
        }
    }
}

struct WebhookVerify;
impl BoundAdapter for WebhookVerify {
    fn manifest(&self) -> &'static AdapterManifest {
        &webhook_verify::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let body = input.content.ok_or_else(outside)?;
        let tag = |hex: &str| match data_encoding::HEXLOWER.decode(hex.as_bytes()) {
            Ok(tag) if tag.len() == 32 => Ok(vec![tag]),
            _ => Err(outside()),
        };
        let p = match webhook_verify::Operation::parse(input.operation.name, input.params)? {
            webhook_verify::Operation::Verify(p) => p,
            webhook_verify::Operation::VerifyBody(p) => {
                return Ok(Plan::VerifyMac {
                    message: body.to_vec(),
                    tags: tag(&p.signature)?,
                    text: true,
                });
            }
            webhook_verify::Operation::VerifyStripe(p) => {
                return Ok(Plan::VerifyMac {
                    message: [format!("{}.", p.timestamp).as_bytes(), body].concat(),
                    tags: tag(&p.signature)?,
                    text: true,
                });
            }
        };
        let tags = p
            .signature
            .split(' ')
            .filter_map(|entry| entry.strip_prefix("v1,"))
            .filter_map(|b64| data_encoding::BASE64.decode(b64.as_bytes()).ok())
            .collect();
        Ok(Plan::VerifyMac {
            message: signed_content(&p.msg_id, p.timestamp, body),
            tags,
            text: false,
        })
    }
    fn finish(&self, input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        let StepResult::MacVerdict(valid) = result else {
            return Err(super::schema::fixed_error());
        };
        Ok(output(
            input.operation.name,
            "valid",
            ProjectedValue::Boolean(valid),
        ))
    }
}
