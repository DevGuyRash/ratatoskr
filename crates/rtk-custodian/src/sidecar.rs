//! Custodian-terminated egress (§7.11, §17.5, D4). Each request goes through the existing
//! passport, policy, journal and budget pipeline. This module has no handle-only use API.
//! The agent holds a per-run placeholder; only the custodian replaces it at the declared
//! credential position. Responses, including headers, are scrubbed before being persisted.
use crate::adapter::schema::outside;
use crate::value::SecretValue;
use crate::{Custodian, Error, Result};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use rtk_secrets::policy::{ContainedForm, Destination, UseClause, UseForm, path_within};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
mod server;
pub use server::{
    EgressProxy, OutputCollector, PendingUse, ProxyInfo, ProxyPermit, TYPED_USE_PATH,
    ToolConnections, ToolOutput, authorization_channel,
};

pub const MAX_HTTP_BYTES: usize = 512 * 1024;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_REDIRECTS: usize = 5;

/// Credential-free HTTP request encoded as a use's `content`; its SHA-256 is carried in the
/// signed `content_sha256` parameter. The proxy obtains that signature from the gate for each
/// request, after the gate's EffectRunner journals the attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpUse {
    pub origin: String,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    pub placeholder: String,
}

/// Persisted, scrubbed response. No raw provider error or response is logged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpOutput {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

/// Check a contained call before submitting its effect. Admission repeats this in custody.
pub fn check_request(content: &[u8], clause: &UseClause) -> Result<()> {
    ContainedPlan::decode(content, clause)?
        .admission()
        .check(&clause.form)?;
    Ok(())
}

pub(crate) struct ContainedPlan {
    pub request: HttpUse,
    /// What the policy grants.
    form: ContainedForm,
    position: String,
    /// Where the credential goes in this request.
    slot: (ContainedForm, String),
    method_constraint: Option<String>,
    path_constraint: Option<String>,
}
impl ContainedPlan {
    pub(crate) fn decode(content: &[u8], clause: &UseClause) -> Result<Self> {
        let UseForm::Contained {
            form,
            position,
            method,
            path_prefix,
        } = &clause.form
        else {
            return Err(outside());
        };
        let mut request: HttpUse = rtk_codec::from_slice_with_limits(
            content,
            rtk_codec::Limits {
                max_size: MAX_HTTP_BYTES + MAX_HEADER_BYTES,
                max_depth: 12,
                max_seq_len: MAX_HTTP_BYTES,
            },
        )
        .map_err(|_| outside())?;
        request.validate()?;
        let Destination::Origin { origin, .. } = &clause.destination else {
            return Err(outside());
        };
        if rtk_net::Origin::parse(&request.origin)? != rtk_net::Origin::parse(origin)? {
            return Err(Error::denied("request left the pinned origin"));
        }
        request.origin = rtk_net::Origin::parse(origin)?.as_str().to_owned();
        if *form == ContainedForm::HttpHeader {
            clean_headers(&[(position.clone(), String::new())])?;
        }
        if (method.is_some() || path_prefix.is_some())
            && request
                .headers
                .iter()
                .any(|(name, _)| REROUTING.contains(&name.to_ascii_lowercase().as_str()))
        {
            return Err(Error::denied("a header names another method or path"));
        }
        Ok(Self {
            slot: request.slot(*form, position)?,
            request,
            form: *form,
            position: position.clone(),
            method_constraint: method.clone(),
            path_constraint: path_prefix.clone(),
        })
    }
    pub(crate) fn admission(&self) -> rtk_secrets::machine::ContainedRequest<'_> {
        rtk_secrets::machine::ContainedRequest {
            form: self.form,
            position: &self.position,
            method: Some(&self.request.method),
            path: Some(&self.request.path),
        }
    }
}
use rtk_types::Outcome;

impl HttpUse {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(rtk_codec::to_vec(self)?)
    }
    // Keep the slot's location as well as both sides of it. Replacing a placeholder
    // with a fixed marker alone would confuse that marker with literal tool input.
    fn approval_digest(&self, slot: Option<&(ContainedForm, String)>) -> Result<[u8; 32]> {
        let mut intent = self.clone();
        intent.placeholder.clear();
        let mut offset = None;
        if let Some((form, position)) = slot {
            let needle = self.placeholder.as_bytes();
            match form {
                ContainedForm::HttpHeader | ContainedForm::HttpBasic => {
                    let basic = *form == ContainedForm::HttpBasic;
                    let name = if basic {
                        "authorization"
                    } else {
                        position.as_str()
                    };
                    let (_, header) = intent
                        .headers
                        .iter_mut()
                        .find(|(key, _)| key == name)
                        .ok_or_else(outside)?;
                    let bytes = if basic {
                        decode_basic(header.as_bytes())?
                    } else {
                        header.as_bytes().to_vec()
                    };
                    let at = placeholder_offset(&bytes, needle)?;
                    offset = Some(at as u64);
                    let mut literal = bytes;
                    literal.drain(at..at + needle.len());
                    *header = data_encoding::BASE64.encode(&literal);
                }
                ContainedForm::FormFill => {
                    intent.body = fill_form(&self.body, position, &self.placeholder, "")?;
                }
                _ => return Err(Outcome::CapabilityAbsent.into()),
            }
        }
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.http-approval/1",
            &(slot, offset, intent),
        )?)
    }

    /// Where the credential of a use granted as `form` at `position` goes in this request. A
    /// program whose variable, file or input holds the placeholder (§7.11 "Process forms") decides
    /// that itself: it is the one header or form field it put the placeholder in.
    fn slot(&self, form: ContainedForm, position: &str) -> Result<(ContainedForm, String)> {
        if !matches!(
            form,
            ContainedForm::Env | ContainedForm::File | ContainedForm::Stdin
        ) {
            return Ok((form, position.to_owned()));
        }
        let needle = self.placeholder.as_bytes();
        let holds = |bytes: &[u8]| !needle.is_empty() && placeholder_offset(bytes, needle).is_ok();
        let mut found = Vec::new();
        for (name, value) in &self.headers {
            if holds(value.as_bytes()) {
                found.push((ContainedForm::HttpHeader, name.clone()));
            } else if name.eq_ignore_ascii_case("authorization")
                && decode_basic(value.as_bytes()).is_ok_and(|login| holds(&login))
            {
                found.push((ContainedForm::HttpBasic, String::new()));
            }
        }
        found.extend(
            url::form_urlencoded::parse(&self.body)
                .filter(|(_, value)| value.as_bytes() == needle)
                .map(|(field, _)| (ContainedForm::FormFill, field.into_owned())),
        );
        match found.as_slice() {
            [slot] => Ok(slot.clone()),
            _ => Err(outside()),
        }
    }

    fn validate(&self) -> Result<()> {
        if self.body.len() > MAX_HTTP_BYTES
            || self.placeholder.len() < 16
            || self.placeholder.len() > 256
            || !self
                .placeholder
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !self.path.starts_with('/')
            || self.path.starts_with("//")
            || self.path.contains(['#', '\\'])
            || self.headers.len() > 64
        {
            return Err(outside());
        }
        let origin = rtk_net::Origin::parse(&self.origin)?;
        let destination = rtk_net::Destination::parse(&format!("{}{}", self.origin, self.path))?;
        if destination.protocol() != rtk_net::Protocol::Https
            || destination.origin() != &origin
            || destination.url() != format!("{}{}", origin.as_str(), self.path)
        {
            return Err(outside());
        }
        let method = Method::from_bytes(self.method.as_bytes()).map_err(|_| outside())?;
        if matches!(method, Method::CONNECT | Method::TRACE) {
            return Err(outside());
        }
        clean_headers(&self.headers)?;
        Ok(())
    }
}

/// Headers by which some servers act on another method or path than the request's own, which is
/// what the creator limited.
const REROUTING: [&str; 5] = [
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
];

fn clean_headers(headers: &[(String, String)]) -> Result<HeaderMap> {
    if headers
        .iter()
        .map(|(k, v)| k.len() + v.len() + 4)
        .sum::<usize>()
        > MAX_HEADER_BYTES
    {
        return Err(outside());
    }
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let name = HeaderName::from_lowercase(name.as_bytes()).map_err(|_| outside())?;
        if matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "upgrade"
                | "proxy-authorization"
                | "proxy-connection"
                | "forwarded"
                | "x-forwarded-for"
                | "x-real-ip"
        ) {
            return Err(outside());
        }
        // The answer is scrubbed as it is received, so none is asked for in another coding.
        if matches!(name.as_str(), "accept-encoding" | "te") {
            continue;
        }
        if map
            .insert(name, HeaderValue::from_str(value).map_err(|_| outside())?)
            .is_some()
        {
            return Err(outside());
        }
    }
    Ok(map)
}

fn substitute(
    plan: &ContainedPlan,
    value: &SecretValue,
) -> Result<(HeaderMap, Zeroizing<Vec<u8>>)> {
    let mut headers = clean_headers(&plan.request.headers)?;
    let mut body = Zeroizing::new(plan.request.body.clone());
    let placeholder = plan.request.placeholder.as_bytes();
    let (form, position) = &plan.slot;
    match form {
        ContainedForm::HttpHeader | ContainedForm::HttpBasic => {
            let name = if *form == ContainedForm::HttpBasic {
                http::header::AUTHORIZATION
            } else {
                HeaderName::from_bytes(position.as_bytes()).map_err(|_| outside())?
            };
            let old = headers.get(&name).ok_or_else(outside)?;
            let new = if *form == ContainedForm::HttpBasic {
                let decoded = Zeroizing::new(decode_basic(old.as_bytes())?);
                let replaced = replace_once(&decoded, placeholder, value.expose())?;
                Zeroizing::new(
                    format!("Basic {}", data_encoding::BASE64.encode(&replaced)).into_bytes(),
                )
            } else {
                replace_once(old.as_bytes(), placeholder, value.expose())?
            };
            let mut header = HeaderValue::from_bytes(&new)
                .map_err(|_| Error::denied("credential cannot occupy this header"))?;
            header.set_sensitive(true);
            headers.insert(name, header);
        }
        ContainedForm::FormFill => {
            if headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                != Some("application/x-www-form-urlencoded")
            {
                return Err(outside());
            }
            let raw = std::str::from_utf8(value.expose()).map_err(|_| outside())?;
            body = Zeroizing::new(fill_form(
                &body,
                position,
                &plan.request.placeholder,
                raw,
            )?);
        }
        _ => return Err(Outcome::CapabilityAbsent.into()),
    }
    Ok((headers, body))
}
fn decode_basic(header: &[u8]) -> Result<Vec<u8>> {
    let encoded = header.strip_prefix(b"Basic ").ok_or_else(outside)?;
    data_encoding::BASE64.decode(encoded).map_err(|_| outside())
}

fn fill_form(body: &[u8], position: &str, placeholder: &str, replacement: &str) -> Result<Vec<u8>> {
    std::str::from_utf8(body).map_err(|_| outside())?;
    let fields: Vec<_> = url::form_urlencoded::parse(body).into_owned().collect();
    let mut slots = fields.iter().filter(|(key, _)| key == position);
    if slots.next().map(|(_, value)| value.as_str()) != Some(placeholder) || slots.next().is_some()
    {
        return Err(outside());
    }
    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
    for (key, field) in fields {
        encoded.append_pair(&key, if key == position { replacement } else { &field });
    }
    Ok(encoded.finish().into_bytes())
}

fn placeholder_offset(input: &[u8], needle: &[u8]) -> Result<usize> {
    let mut matches = input
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle);
    let (offset, _) = matches.next().ok_or_else(outside)?;
    if matches.next().is_some() {
        return Err(outside());
    }
    Ok(offset)
}

fn replace_once(input: &[u8], needle: &[u8], value: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let offset = placeholder_offset(input, needle)?;
    let mut result = Zeroizing::new(input[..offset].to_vec());
    result.extend_from_slice(value);
    result.extend_from_slice(&input[offset + needle.len()..]);
    Ok(result)
}

/// The response a contained use releases toward the agent (§7.11 step 7, scrubbing): its
/// header names, header values and body are all checked, never the session's placeholder in
/// them. Against a Tier L value (`whole`) the check is one comparison, made when the response is
/// released ([`crate::usepath::Release::Whole`]), whose result shows only as a whole: a response
/// holding the value or an encoding of it anywhere is replaced as a whole by the handle, keeping
/// only its status, so where it matched, and which candidate, never shows (§7.11 Tier L); a
/// header that cannot be released fails the use only there, and a match replaces that failure
/// too. A response whose body came compressed is never released: the use fails instead.
/// What that check reads, every reply of the use as it was received, the caller supplies.
/// Otherwise a header named by it is dropped and every other match is replaced by the handle.
fn released(
    scrubber: crate::scrub::Scrubber,
    whole: bool,
    handle: rtk_types::SecretHandleId,
    placeholder: &str,
    response: &rtk_net::HttpResponse,
) -> Result<crate::usepath::Release> {
    let handle = handle.to_string();
    let opaque = placeholder.as_bytes();
    let status = response.status.as_u16();
    let coded = crate::net::coded(&response.headers, &response.body);
    if coded && !whole {
        return Err(Error::unknown(crate::net::CODED));
    }
    let headers: Vec<_> = response
        .headers
        .iter()
        .filter(|(name, _)| {
            !matches!(
                name.as_str(),
                "connection"
                    | "transfer-encoding"
                    | "content-length"
                    | "set-cookie"
                    | "set-cookie2"
            )
        })
        .collect();
    if whole {
        let kept: std::result::Result<Vec<_>, _> = headers
            .iter()
            .map(|(name, value)| {
                std::str::from_utf8(value.as_bytes()).map(|value| (name.to_string(), value.into()))
            })
            .collect();
        let released = match kept {
            _ if coded => Err(Error::unknown(crate::net::CODED)),
            Ok(headers) => Ok(rtk_codec::to_vec(&HttpOutput {
                status,
                headers,
                body: response.body.to_vec(),
            })?),
            // The response was received, so a header that cannot be released leaves the use's
            // outcome unknown; that too is decided with the check.
            Err(_) => Err(Error::unknown(outside().reason)),
        };
        let withheld = HttpOutput {
            status,
            headers: Vec::new(),
            body: handle.into_bytes(),
        };
        return Ok(crate::usepath::Release::Whole(
            crate::usepath::WholeRelease {
                scrubber,
                opaque: opaque.to_vec(),
                checked: Vec::new(),
                released,
                withheld: rtk_codec::to_vec(&withheld)?,
            },
        ));
    }
    let mut echo = false;
    let mut output = HttpOutput {
        status,
        headers: Vec::new(),
        body: Vec::new(),
    };
    for (name, value) in headers {
        if scrubber.found_outside(name.as_str().as_bytes(), opaque) {
            echo = true;
            continue;
        }
        let (clean, found) = scrubber.scrub_outside(value.as_bytes(), handle.as_bytes(), opaque);
        echo |= found;
        output.headers.push((
            name.to_string(),
            String::from_utf8(clean).map_err(|_| outside())?,
        ));
    }
    let (body, found) = scrubber.scrub_outside(&response.body, handle.as_bytes(), opaque);
    output.body = body;
    Ok(crate::usepath::Release::Ready(
        rtk_codec::to_vec(&output)?,
        echo || found,
    ))
}

impl Custodian {
    /// Perform a contained use: substitute the credential at its position toward the pinned
    /// origin, follow the creator's redirect envelope, and release the final response through
    /// [`released`] (`whole` for a Tier L value).
    pub(crate) async fn execute_contained(
        &self,
        plan: &ContainedPlan,
        destination: &Destination,
        value: &SecretValue,
        handle: rtk_types::SecretHandleId,
        whole: bool,
    ) -> Result<crate::usepath::Release> {
        let Destination::Origin { identity_pin, .. } = destination else {
            return Err(outside());
        };
        let origin = &plan.request.origin;
        let network = self
            .network(Some(*identity_pin))
            .ok_or_else(|| Error::from(Outcome::CapabilityAbsent))?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut current = plan.request.path.clone();
        let mut method =
            Method::from_bytes(plan.request.method.as_bytes()).map_err(|_| outside())?;
        let mut scrubber = Some(crate::scrub::Scrubber::for_kind(
            value.expose(),
            if plan.slot.0 == ContainedForm::HttpBasic {
                rtk_types::SecretKind::Login
            } else {
                rtk_types::SecretKind::Token
            },
        ));
        if whole && scrubber.as_ref().is_some_and(|s| !s.comparable()) {
            return Err(crate::scrub::incomparable());
        }
        // Toward a Tier L release every reply, redirects included, is kept as it arrives.
        let received = crate::usepath::Received::new(if whole {
            crate::usepath::Check::Whole
        } else {
            crate::usepath::Check::Scrub
        });
        let mut status = None;
        let mut sent = false;
        let mut nonce = None;
        let result = async {
            let mut hop = 0;
            loop {
                let (mut headers, mut body) = substitute(plan, value)?;
                if method == Method::GET && plan.request.method != "GET" {
                    body.clear();
                    headers.remove(http::header::CONTENT_TYPE);
                }
                let target = rtk_net::Destination::parse(&format!("{origin}{current}"))?;
                if target.origin().as_str() != origin {
                    return Err(Error::denied("redirect left the pin"));
                }
                crate::dpop::bind(
                    &mut headers,
                    value,
                    &method,
                    target.url(),
                    nonce.as_ref(),
                    self.now(),
                )?;
                // Apply the creator's method/path constraints to every redirected request too.
                let request = crate::adapter::HttpPlan {
                    method: method.clone(),
                    path: current.clone(),
                    headers: headers
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                    body: Vec::new(),
                    credential: false,
                };
                let response =
                    tokio::time::timeout_at(deadline, send_raw(&network, target, &request, body))
                        .await
                        .map_err(|_| Error::unknown("egress deadline"))??;
                sent = true;
                received.keep_reply(&response.headers, &response.body);
                status = Some(response.status.as_u16());
                // The destination refused a bound token's proof only for want of its nonce.
                if value.proof_key().is_some()
                    && nonce.is_none()
                    && let Some(asked) =
                        crate::dpop::asked_nonce(response.status, &response.headers)
                {
                    nonce = Some(asked);
                    continue;
                }
                let status = response.status.as_u16();
                if (300..400).contains(&status)
                    && let Some(location) = response
                        .headers
                        .get(http::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                {
                    // A redirect outside the creator's envelope is an HTTP response,
                    // not a new request or a policy refusal after an effect was sent.
                    let next = url::Url::parse(&format!("{origin}{current}"))
                        .ok()
                        .and_then(|base| base.join(location).ok());
                    if let Some(next) = next
                        && let Ok(parsed) = rtk_net::Destination::parse(next.as_str())
                        && parsed.protocol() == rtk_net::Protocol::Https
                        && parsed.origin().as_str() == origin
                    {
                        let next_method = if status == 303
                            || matches!(status, 301 | 302) && method == Method::POST
                        {
                            Method::GET
                        } else {
                            method.clone()
                        };
                        if !plan
                            .method_constraint
                            .as_deref()
                            .is_some_and(|m| m != next_method.as_str())
                            && !plan
                                .path_constraint
                                .as_deref()
                                .is_some_and(|p| !path_within(p, next.path()))
                        {
                            if hop == MAX_REDIRECTS {
                                return Err(Error::unknown("redirect limit"));
                            }
                            hop += 1;
                            method = next_method;
                            current = next
                                .as_str()
                                .strip_prefix(origin)
                                .ok_or_else(outside)?
                                .to_owned();
                            continue;
                        }
                    }
                }
                // Only the response the use releases is checked against the value.
                let scrubber = scrubber.take().ok_or_else(outside)?;
                return released(
                    scrubber,
                    whole,
                    handle,
                    &plan.request.placeholder,
                    &response,
                );
            }
        }
        .await;
        let result = result.map_err(|error| {
            if sent {
                Error::unknown(error.reason)
            } else {
                error
            }
        });
        match (result, status, scrubber.take()) {
            (Ok(crate::usepath::Release::Whole(mut release)), _, _) => {
                release.checked = received.into_kept();
                Ok(crate::usepath::Release::Whole(release))
            }
            // A Tier L use that failed after a reply came back is decided with the check too.
            (Err(error), Some(status), Some(scrubber)) if whole => {
                let withheld = HttpOutput {
                    status,
                    headers: Vec::new(),
                    body: handle.to_string().into_bytes(),
                };
                Ok(crate::usepath::Release::Whole(
                    crate::usepath::WholeRelease {
                        scrubber,
                        opaque: plan.request.placeholder.as_bytes().to_vec(),
                        checked: received.into_kept(),
                        released: Err(error),
                        withheld: rtk_codec::to_vec(&withheld)?,
                    },
                ))
            }
            (result, _, _) => result,
        }
    }
}

/// Send over an rtk-net-created connection while retaining redirection headers for the
/// contained-use redirect rule. Network never follows redirects; this caller owns each hop.
pub(crate) async fn send_raw(
    network: &rtk_net::Network,
    target: rtk_net::Destination,
    plan: &crate::adapter::HttpPlan,
    body: Zeroizing<Vec<u8>>,
) -> Result<rtk_net::HttpResponse> {
    use http_body_util::BodyExt;
    let limits = rtk_net::Limits {
        request_bytes: MAX_HTTP_BYTES,
        response_bytes: MAX_HTTP_BYTES,
        ..rtk_net::Limits::default()
    };
    let progress = rtk_net::SendProgress::default();
    let connection = network
        .connect_https(target.clone(), limits, progress.clone())
        .await
        .map_err(|e| Error::new(rtk_types::HasOutcome::outcome(&e), crate::net::NOT_SENT))?;
    let host = target
        .origin()
        .as_str()
        .strip_prefix("https://")
        .ok_or_else(outside)?;
    let (mut sender, driver) = hyper::client::conn::http1::handshake::<
        _,
        http_body_util::Full<bytes::Bytes>,
    >(hyper_util::rt::TokioIo::new(connection))
    .await
    .map_err(|_| Error::new(Outcome::Failed, crate::net::NOT_SENT))?;
    let mut request = http::Request::builder()
        .method(plan.method.clone())
        .uri(&plan.path)
        .body(http_body_util::Full::new(bytes::Bytes::from_owner(body)))
        .map_err(|_| outside())?;
    for (name, value) in &plan.headers {
        request.headers_mut().insert(name.clone(), value.clone());
    }
    request.headers_mut().insert(
        http::header::HOST,
        HeaderValue::from_str(host).map_err(|_| outside())?,
    );
    let operation = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| Error::unknown("egress response missing"))?;
        let (parts, mut incoming) = response.into_parts();
        if parts
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len() + 4)
            .sum::<usize>()
            > MAX_HEADER_BYTES
        {
            return Err(Error::unknown("egress response header bound"));
        }
        let mut body = Zeroizing::new(Vec::new());
        while let Some(frame) = incoming.frame().await {
            let frame = frame.map_err(|_| Error::unknown("egress response incomplete"))?;
            if let Ok(chunk) = frame.into_data() {
                if chunk.len() > MAX_HTTP_BYTES.saturating_sub(body.len()) {
                    return Err(Error::unknown("egress response size"));
                }
                body.extend_from_slice(&chunk);
            }
        }
        Ok(rtk_net::HttpResponse {
            status: parts.status,
            headers: parts.headers,
            body,
            first_byte_written: progress.first_byte_written(),
            internal_exception: None,
        })
    };
    tokio::pin!(operation, driver);
    tokio::select! { result = &mut operation => result, _ = &mut driver => operation.await }
}

/// §7.11 "Process forms": a tool that read its placeholder from a variable, a file or its input puts
/// it where its service wants it, and in one place.
#[test]
fn a_programs_placeholder_is_found_in_the_one_place_it_was_put() {
    let request = |headers: &[(&str, String)], body: &str| HttpUse {
        origin: "https://example.org".into(),
        method: "POST".into(),
        path: "/resource".into(),
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect(),
        body: body.into(),
        placeholder: "placeholder-of-a-run".into(),
    };
    let bearer = ("x-api-key", "placeholder-of-a-run".to_owned());
    let login = data_encoding::BASE64.encode(b"me:placeholder-of-a-run");
    let basic = ("authorization", format!("Basic {login}"));
    let form = "a=1&password=placeholder-of-a-run";
    for (request, slot) in [
        (
            request(&[bearer.clone()], "a=1"),
            Some((ContainedForm::HttpHeader, "x-api-key".to_owned())),
        ),
        (
            request(&[basic], "a=1"),
            Some((ContainedForm::HttpBasic, String::new())),
        ),
        (
            request(&[], form),
            Some((ContainedForm::FormFill, "password".to_owned())),
        ),
        (request(&[bearer], form), None),
        (request(&[], "a=1"), None),
    ] {
        assert_eq!(request.slot(ContainedForm::File, "/tmp/key").ok(), slot);
    }
}

#[test]
fn approval_digest_binds_the_request_around_the_credential_slot() {
    for form in [
        ContainedForm::HttpHeader,
        ContainedForm::HttpBasic,
        ContainedForm::FormFill,
    ] {
        let slot = (form, "authorization".to_owned());
        let request = |placeholder: &str| {
            let mut request = HttpUse {
                origin: "https://example.org".into(),
                method: "POST".into(),
                path: "/resource".into(),
                headers: vec![],
                body: b"amount=1".to_vec(),
                placeholder: placeholder.to_owned(),
            };
            if form == ContainedForm::FormFill {
                request
                    .body
                    .extend_from_slice(format!("&authorization={placeholder}").as_bytes());
            } else {
                let value = format!("x{placeholder}");
                let header = if form == ContainedForm::HttpBasic {
                    format!("Basic {}", data_encoding::BASE64.encode(value.as_bytes()))
                } else {
                    value
                };
                request.headers.push((slot.1.clone(), header));
            }
            request
        };
        let digest = |r: &HttpUse| r.approval_digest(Some(&slot)).unwrap();
        let first = request("firstplaceholder");
        let retry = request("secondplaceholder");
        assert_eq!(digest(&first), digest(&retry));
        let mut changed = retry.clone();
        changed.path.push('2');
        assert_ne!(digest(&first), digest(&changed));
        let mut changed = retry.clone();
        changed.body.extend_from_slice(b"&amount=2");
        assert_ne!(digest(&first), digest(&changed));
        if form == ContainedForm::HttpHeader {
            let mut moved = retry;
            moved.headers[0].1 = format!("{}x", moved.placeholder);
            assert_ne!(digest(&first), digest(&moved));
        }
    }
}
