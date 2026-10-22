//! AWS SigV4 re-signing (DEC-E1-AWS-TAXONOMY). Routing comes from the pinned published
//! S3 service model in `adapters/aws-s3-model.json`. Unsupported protocols, ambiguous routes
//! and credential-issuing operations are refused before opening a connection. Other modeled
//! requests are MRA-4 and always need an E3 journal record. No signing result is returned.
//!
//! The imported value is three newline-separated fields: access-key ID, secret-access key,
//! and optional session token. These fields are parsed only here, never in configuration or
//! the endpoint. The tool submits [`Request`] with a content digest bound into its passport.
use super::schema::{AdapterManifest, aws_sigv4, fixed_error, outside};
use super::{BoundAdapter, Finish, HttpPlan, Plan, PlanInput, Projection, StepResult};
use crate::value::SecretValue;
use crate::{Error, Result};
use http::{HeaderName, HeaderValue, Method, header};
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
/// Credential-issuing and permission-minting routes have no issuance protocol in this build.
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
    if model.credential_issuing.contains(*name)
        || (name.starts_with("Put") || name.starts_with("Delete"))
            && (name.contains("Policy") || name.contains("Acl") || name.contains("PublicAccess"))
        || request
            .headers
            .keys()
            .any(|name| name.starts_with("x-amz-grant-") || name == "x-amz-acl")
    {
        return Err(Error::denied(
            "AWS authority operation has no issuance-bound protocol",
        ));
    }
    Ok((*name).clone())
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
        operation(&request)?;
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
    let owned = SecretValue::new(Zeroizing::new(value.to_vec()));
    credentials(&owned).ok()?;
    value.split(|b| *b == b'\n').nth(1)
}

/// Add the credential's components to `scrubber`: the access-key ID, the secret-access key and
/// any session token each appear on their own, never as the stored triple. A missing session
/// token still holds its place, so every AWS credential has the same components to check.
pub(crate) fn extend_scrubber(
    scrubber: &mut crate::scrub::Scrubber,
    value: &SecretValue,
) -> Result<()> {
    let (id, key, token) = credentials(value)?;
    scrubber.extend(id.as_bytes());
    scrubber.extend(key);
    match token {
        Some(token) => scrubber.extend(token.as_bytes()),
        None => scrubber.extend_missing(),
    }
    Ok(())
}

/// Secret fields are borrowed directly from the zeroizing value. No Deserialize, Debug or
/// standalone credential configuration exists for AWS.
fn credentials(value: &SecretValue) -> Result<(&str, &[u8], Option<&str>)> {
    let mut fields = value.expose().split(|b| *b == b'\n');
    let id = fields
        .next()
        .and_then(|b| std::str::from_utf8(b).ok())
        .ok_or_else(outside)?;
    let key = fields.next().ok_or_else(outside)?;
    let token = fields
        .next()
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| outside())?;
    if fields.next().is_some()
        || !(16..=128).contains(&id.len())
        || !(16..=256).contains(&key.len())
        || !id.bytes().all(|b| b.is_ascii_alphanumeric())
        || token.is_some_and(|s| s.len() > 16384 || !s.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(Error::denied("AWS credential format"));
    }
    Ok((id, key, token))
}

// Called only on ComputePool. The signature stays attached to the gate's own HTTP plan.
fn sign(mut plan: AwsPlan, value: &SecretValue) -> Result<HttpPlan> {
    let (id, key, token) = credentials(value)?;
    let url = rtk_net::Destination::parse(&format!("{}{}", plan.origin, plan.http.path))?;
    if url.origin().as_str() != plan.origin {
        return Err(outside());
    }
    let host = plan.origin.strip_prefix("https://").ok_or_else(outside)?;
    let seconds = i64::try_from(plan.at.as_millis() / 1000).map_err(|_| outside())?;
    let at = time::OffsetDateTime::from_unix_timestamp(seconds).map_err(|_| outside())?;
    let date = format!("{:04}{:02}{:02}", at.year(), u8::from(at.month()), at.day());
    let timestamp = format!(
        "{date}T{:02}{:02}{:02}Z",
        at.hour(),
        at.minute(),
        at.second()
    );
    let hash = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&plan.http.body));
    plan.http.headers.extend([
        (
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&timestamp).map_err(|_| outside())?,
        ),
        (
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(&hash).map_err(|_| outside())?,
        ),
    ]);
    if let Some(token) = token {
        let mut header = HeaderValue::from_maybe_shared(bytes::Bytes::from_owner(Zeroizing::new(
            token.as_bytes().to_vec(),
        )))
        .map_err(|_| outside())?;
        header.set_sensitive(true);
        plan.http
            .headers
            .push((HeaderName::from_static("x-amz-security-token"), header));
    }
    let mut canonical = BTreeMap::new();
    canonical.insert("host".to_owned(), Zeroizing::new(host.to_owned()));
    for (name, value) in &plan.http.headers {
        let value = value
            .to_str()
            .map_err(|_| outside())?
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        canonical.insert(name.to_string(), Zeroizing::new(value));
    }
    let signed_headers = canonical.keys().cloned().collect::<Vec<_>>().join(";");
    // This string may contain a session token and must be erased on every return path.
    let mut header_block = Zeroizing::new(String::new());
    for (key, value) in &canonical {
        use std::fmt::Write;
        writeln!(&mut *header_block, "{key}:{}", value.as_str()).map_err(|_| outside())?;
    }
    for value in canonical.values_mut() {
        zeroize::Zeroize::zeroize(value);
    }
    let (path, query) = plan
        .http
        .path
        .split_once('?')
        .unwrap_or((&plan.http.path, ""));
    let path = path
        .split('/')
        .map(|s| decode_percent(s).map(|s| super::schema::encode_segment(&s)))
        .collect::<Result<Vec<_>>>()?
        .join("/");
    let mut query = query_pairs(query)?
        .into_iter()
        .map(|(k, v)| {
            (
                super::schema::encode_segment(&k),
                super::schema::encode_segment(&v),
            )
        })
        .collect::<Vec<_>>();
    query.sort();
    let query = query
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical = Zeroizing::new(format!(
        "{}\n{path}\n{query}\n{}\n{signed_headers}\n{hash}",
        plan.http.method, *header_block
    ));
    let scope = format!("{date}/{}/{}/aws4_request", plan.region, plan.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(canonical.as_bytes()))
    );
    let mut prefixed = Zeroizing::new(b"AWS4".to_vec());
    prefixed.extend_from_slice(key);
    let date_key = Zeroizing::new(rtk_crypto::hmac_sha256(&prefixed, date.as_bytes()));
    let region_key = Zeroizing::new(rtk_crypto::hmac_sha256(&*date_key, plan.region.as_bytes()));
    let service_key = Zeroizing::new(rtk_crypto::hmac_sha256(
        &*region_key,
        plan.service.as_bytes(),
    ));
    let signing_key = Zeroizing::new(rtk_crypto::hmac_sha256(&*service_key, b"aws4_request"));
    let signature =
        data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&*signing_key, to_sign.as_bytes()));
    let mut auth = HeaderValue::from_str(&format!("AWS4-HMAC-SHA256 Credential={id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}")).map_err(|_| outside())?;
    auth.set_sensitive(true);
    plan.http.headers.push((header::AUTHORIZATION, auth));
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
        let (id, key, token) = credentials(value)?;
        let mut scrubber = crate::scrub::Scrubber::new(key);
        scrubber.extend(id.as_bytes());
        if let Some(token) = token {
            scrubber.extend(token.as_bytes());
        }
        let body = received.scrub(&scrubber, &body, b"[sealed credential]");
        aws_sigv4::project(
            "request",
            &serde_json::json!({ "status": status, "body_base64": data_encoding::BASE64.encode(&body) }),
        )
    }
}
