//! AWS SigV4 re-signing (DEC-E1-AWS-TAXONOMY). Routing comes from the pinned published
//! S3 service model in `adapters/aws-s3-model.json`. Unsupported protocols, ambiguous routes
//! and credential-issuing operations are refused before opening a connection. A request that
//! changes who may do what ([`change`]) is signed only after a person confirmed that very request.
//! Other modeled requests are MRA-4 and always need an E3 journal record. No signing result is returned.
//!
//! The imported value is three newline-separated fields: access-key ID, secret-access key,
//! and optional session token. These fields are parsed only here, never in configuration or
//! the endpoint. The tool submits [`Request`] with a content digest bound into its passport.
use super::schema::{AdapterManifest, aws_sigv4, fixed_error, outside};
use super::{BoundAdapter, Finish, HttpPlan, Plan, PlanInput, Projection, StepResult};
use crate::protocol::AuthorityChange;
use crate::value::SecretValue;
use crate::{Error, Result};
use http::{HeaderName, HeaderValue, Method};
use rtk_net::sigv4::{self, Credentials};
use rtk_secrets::policy::Destination;
use rtk_types::{MraClass, Timestamp, UseClass};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use zeroize::Zeroizing;

/// An unsigned tool request; the custodian replaces every authentication header. Body bytes
/// are bound by the passport's `content_sha256`. Only path-style S3 endpoints are admitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

/// A validated request plan containing no credential or signature.
#[derive(Clone)]
pub struct AwsPlan {
    pub(crate) http: HttpPlan,
    region: String,
    service: String,
    at: Timestamp,
    origin: String,
    pub(crate) change: Option<AuthorityChange>,
}

#[derive(Deserialize)]
struct Model {
    operations: BTreeMap<String, Route>,
    credential_issuing: BTreeSet<String>,
}
#[derive(Deserialize)]
struct Route {
    method: String,
    #[serde(rename = "requestUri")]
    path: String,
    required_headers: Vec<String>,
    required_query: Vec<String>,
    allowed_query: Vec<String>,
}
fn model() -> Result<&'static Model> {
    static MODEL: OnceLock<std::result::Result<Model, serde_json::Error>> = OnceLock::new();
    MODEL
        .get_or_init(|| serde_json::from_str(include_str!("../../adapters/aws-s3-model.json")))
        .as_ref()
        .map_err(|_| Error::failed("invalid compiled AWS model"))
}

/// Map one request to the published model, without relying on the caller's operation name.
/// Credential-issuing routes have no issuance protocol in this build.
pub fn operation(request: &Request) -> Result<String> {
    if request.path.len() > 8192 || request.headers.len() > 64 || request.body.len() > 524288 {
        return Err(outside());
    }
    let model = model()?;
    let (path, query) = request.path.split_once('?').unwrap_or((&request.path, ""));
    if !path.starts_with('/') || path.starts_with("//") || path.contains(['#', '\\']) {
        return Err(outside());
    }
    // Match the bytes that will actually be sent: normalization must never turn an admitted
    // path into a different AWS operation. S3 keys containing dot segments are refused.
    let url =
        url::Url::parse(&format!("https://aws.invalid{}", request.path)).map_err(|_| outside())?;
    if url.path() != path || url.fragment().is_some() {
        return Err(outside());
    }
    let query = query_pairs(query)?;
    if query
        .keys()
        .any(|k| k.to_ascii_lowercase().starts_with("x-amz-"))
    {
        return Err(outside());
    }
    let mut candidates = Vec::new();
    let mut reserved = BTreeSet::new();
    for route in model.operations.values() {
        reserved.extend(route.required_query.iter().cloned());
        if let Some((_, q)) = route.path.split_once('?') {
            reserved.extend(query_pairs(q)?.into_keys());
        }
    }
    for (name, route) in &model.operations {
        if route.method != request.method {
            continue;
        }
        let (template, required) = route.path.split_once('?').unwrap_or((&route.path, ""));
        let required = query_pairs(required)?;
        if !path_matches(template, path)
            || query.keys().any(|key| {
                key != "x-id" && !required.contains_key(key) && !route.allowed_query.contains(key)
            })
            || query.get("x-id").is_some_and(|id| id != name)
            || required.iter().any(|(k, v)| {
                query.get(k).is_none_or(|actual| {
                    if v.starts_with('{') && v.ends_with('}') {
                        actual.is_empty()
                    } else {
                        actual != v
                    }
                })
            })
            || query.keys().any(|k| {
                reserved.contains(k)
                    && !required.contains_key(k)
                    && !route.required_query.contains(k)
            })
            || route
                .required_query
                .iter()
                .any(|key| query.get(key).is_none_or(|value| value.is_empty()))
            || route
                .required_headers
                .iter()
                .any(|h| !request.headers.contains_key(h))
        {
            continue;
        }
        // CopyObject and PutObject share a URI. The model's required CopySource header is
        // the distinguishing input; choose the most constrained matching route.
        candidates.push((
            route.required_headers.len() + route.required_query.len(),
            name,
        ));
    }
    candidates.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
    let Some((score, name)) = candidates.first() else {
        return Err(outside());
    };
    if candidates.get(1).is_some_and(|(other, _)| other == score) {
        return Err(outside());
    }
    if model.credential_issuing.contains(*name) {
        return Err(Error::denied(
            "AWS credential operation has no issuance-bound protocol",
        ));
    }
    Ok((*name).clone())
}

/// What an SDK adds to each attempt of one request. It decides nothing about the request.
const PER_ATTEMPT: [&str; 3] = [
    "amz-sdk-invocation-id",
    "amz-sdk-request",
    "x-amzn-trace-id",
];

/// What an operation that sets or removes it changes about who may do what, or to whom the service
/// sends the bucket's data from then on.
const AUTHORITY: [&str; 8] = [
    "Policy",
    "Acl",
    "PublicAccess",
    "OwnershipControls",
    "Abac",
    "BucketReplication",
    "BucketNotification",
    "BucketLogging",
];

/// What a person has to confirm before `request` is signed, if it changes who may do what.
pub fn change(request: &Request) -> Result<Option<AuthorityChange>> {
    let operation = operation(request)?;
    let changes = (operation.starts_with("Put") || operation.starts_with("Delete"))
        && AUTHORITY.iter().any(|what| operation.contains(what))
        || request
            .headers
            .keys()
            .any(|name| name.starts_with("x-amz-grant-") || name == "x-amz-acl");
    if !changes {
        return Ok(None);
    }
    let unreadable = || Error::denied("a change of who may do what that nobody can be shown");
    let mut headers = request.headers.clone();
    headers.retain(|name, _| !PER_ATTEMPT.contains(&name.as_str()));
    let change = AuthorityChange {
        operation,
        method: request.method.clone(),
        path: request.path.clone(),
        headers,
        body: String::from_utf8(request.body.clone()).map_err(|_| unreadable())?,
    };
    if rtk_codec::to_vec(&change)?.len() > AuthorityChange::MAX {
        return Err(unreadable());
    }
    Ok(Some(change))
}

fn path_matches(template: &str, path: &str) -> bool {
    let mut actual = path.split('/');
    for segment in template.split('/') {
        if segment.starts_with('{') && segment.ends_with("+}") {
            return actual.next().is_some_and(|s| !s.is_empty());
        }
        let Some(value) = actual.next() else {
            return false;
        };
        if segment.starts_with('{') && segment.ends_with('}') {
            if value.is_empty() {
                return false;
            }
        } else if value != segment {
            return false;
        }
    }
    actual.next().is_none()
}

fn query_pairs(query: &str) -> Result<BTreeMap<String, String>> {
    let mut pairs = BTreeMap::new();
    for entry in query.split('&').filter(|s| !s.is_empty()) {
        let (key, value) = entry.split_once('=').unwrap_or((entry, ""));
        let key = decode_percent(key)?;
        let value = decode_percent(value)?;
        if pairs.insert(key, value).is_some() {
            return Err(outside());
        }
    }
    Ok(pairs)
}
fn decode_percent(text: &str) -> Result<String> {
    let mut bytes = Vec::new();
    let mut input = text.as_bytes().iter();
    while let Some(b) = input.next() {
        if *b == b'%' {
            let hi = input
                .next()
                .and_then(|b| char::from(*b).to_digit(16))
                .ok_or_else(outside)?;
            let lo = input
                .next()
                .and_then(|b| char::from(*b).to_digit(16))
                .ok_or_else(outside)?;
            bytes.push((hi * 16 + lo) as u8);
        } else {
            bytes.push(*b);
        }
    }
    String::from_utf8(bytes).map_err(|_| outside())
}

pub(crate) struct Adapter;
impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        &aws_sigv4::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let aws_sigv4::Operation::Request(p) =
            aws_sigv4::Operation::parse(input.operation.name, input.params)?;
        if input.clause.class != UseClass::Mediated(MraClass::Mra4) {
            return Err(outside());
        }
        let request: Request = rtk_codec::from_slice_with_limits(
            input.content.ok_or_else(outside)?,
            rtk_codec::Limits {
                max_size: 524288,
                max_depth: 8,
                max_seq_len: 524288,
            },
        )
        .map_err(|_| outside())?;
        let change = change(&request)?;
        let Destination::Origin { origin, .. } = &input.clause.destination else {
            return Err(outside());
        };
        let mut headers = Vec::new();
        for (name, value) in request.headers {
            if matches!(
                name.as_str(),
                "authorization"
                    | "host"
                    | "x-amz-date"
                    | "x-amz-content-sha256"
                    | "x-amz-security-token"
            ) {
                continue;
            }
            // Signing covers every remaining header; transport-owned framing is never accepted.
            if matches!(
                name.as_str(),
                "connection"
                    | "content-length"
                    | "transfer-encoding"
                    | "upgrade"
                    | "proxy-authorization"
                    | "user-agent"
            ) {
                return Err(outside());
            }
            headers.push((
                HeaderName::from_lowercase(name.as_bytes()).map_err(|_| outside())?,
                HeaderValue::from_str(&value).map_err(|_| outside())?,
            ));
        }
        Ok(Plan::Aws(AwsPlan {
            http: HttpPlan {
                method: Method::from_bytes(request.method.as_bytes()).map_err(|_| outside())?,
                path: request.path,
                headers,
                body: request.body,
                credential: false,
            },
            region: p.region,
            service: p.service.as_str().to_owned(),
            at: input.now,
            origin: origin.clone(),
            change,
        }))
    }
    fn finish(&self, input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        let StepResult::Http { status, body } = result else {
            return Err(fixed_error());
        };
        Ok(Finish::Output(aws_sigv4::project(
            input.operation.name,
            &serde_json::json!({
                "status": status, "body_base64": data_encoding::BASE64.encode(body),
            }),
        )?))
    }
}

/// The secret part of a well-formed AWS credential triple: its secret-access key.
pub(crate) fn secret_access_key(value: &[u8]) -> Option<&[u8]> {
    Some(Credentials::parse(value).ok()?.secret_access_key)
}

/// Add the credential's components to `scrubber`: the access-key ID, the secret-access key and
/// any session token each appear on their own, never as the stored triple. A missing session
/// token still holds its place, so every AWS credential has the same components to check.
pub(crate) fn extend_scrubber(
    scrubber: &mut crate::scrub::Scrubber,
    value: &SecretValue,
) -> Result<()> {
    let credentials = credentials(value)?;
    scrubber.extend(credentials.access_key_id.as_bytes());
    scrubber.extend(credentials.secret_access_key);
    match credentials.session_token {
        Some(token) => scrubber.extend(token.as_bytes()),
        None => scrubber.extend_missing(),
    }
    Ok(())
}

/// Secret fields are borrowed directly from the zeroizing value. No Deserialize, Debug or
/// standalone credential configuration exists for AWS.
fn credentials(value: &SecretValue) -> Result<Credentials<'_>> {
    Credentials::parse(value.expose()).map_err(|_| Error::denied("AWS credential format"))
}

// Called only on ComputePool. The signature stays attached to the gate's own HTTP plan.
fn sign(mut plan: AwsPlan, value: &SecretValue) -> Result<HttpPlan> {
    let url = rtk_net::Destination::parse(&format!("{}{}", plan.origin, plan.http.path))?;
    if url.origin().as_str() != plan.origin {
        return Err(outside());
    }
    let added = sigv4::sign(
        &credentials(value)?,
        &sigv4::Scope {
            region: &plan.region,
            service: &plan.service,
            at: plan.at,
        },
        &plan.http.method,
        &url,
        plan.http.headers.iter().map(|(name, value)| (name, value)),
        &plan.http.body,
    )
    .map_err(|_| outside())?;
    plan.http.headers.extend(added);
    Ok(plan.http)
}

impl crate::Custodian {
    pub(crate) async fn execute_aws(
        &self,
        plan: AwsPlan,
        destination: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
    ) -> Result<Projection> {
        let owned = SecretValue::new(Zeroizing::new(value.expose().to_vec()));
        let http = self.compute(move || sign(plan, &owned)).await??;
        let (status, body) = self
            .send_http(&aws_sigv4::MANIFEST, destination, &http, value, received)
            .await?;
        let credentials = credentials(value)?;
        let mut scrubber = crate::scrub::Scrubber::new(credentials.secret_access_key);
        scrubber.extend(credentials.access_key_id.as_bytes());
        if let Some(token) = credentials.session_token {
            scrubber.extend(token.as_bytes());
        }
        let body = received.scrub(&scrubber, &body, b"[sealed credential]");
        aws_sigv4::project(
            "request",
            &serde_json::json!({ "status": status, "body_base64": data_encoding::BASE64.encode(&body) }),
        )
    }
}
