//! PRD §13.7 and Appendix E5. Shared qualification addresses only the holder's disposable
//! mapping. Probe replies never include rows, visits, redirect targets or raw errors.
//! Deterministic aliases do not establish a retention horizon, so creation remains manual E3.
//! Deletion is E2 (§10.6): the lookup shows whether the name still leads to the link, and
//! deleting it again changes nothing.
use super::schema::{fixed_error, outside, shlink};
use super::{AdapterManifest, BoundAdapter, Finish, HttpPlan, Plan, PlanInput, StepResult};
use crate::{Error, Result};
use http::{HeaderValue, Method, header};
use rtk_net::{Destination, Origin};
use rtk_secrets::policy::{Destination as PolicyDestination, UseForm};
use rtk_types::{Outcome, Timestamp};
use serde::Deserialize;

/// A shared operation has no credential-bearing plan outside the holder.
#[derive(Clone)]
pub struct Shared(pub(crate) Action);

#[derive(Clone)]
pub(crate) enum Action {
    Use(HttpPlan),
    Begin(String),
    Test(Probe, String),
    Report(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Probe {
    Lookup,
    Visits,
    List,
    Edit,
    Delete,
}

impl Probe {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Lookup => "lookup",
            Self::Visits => "visits",
            Self::List => "list",
            Self::Edit => "edit",
            Self::Delete => "delete",
        }
    }

    pub(crate) fn request(self, path: &str, slug: &str) -> HttpPlan {
        let (method, path, body) = match self {
            Self::Lookup => (Method::GET, path.into(), vec![]),
            Self::Visits => (Method::GET, format!("{path}/visits"), vec![]),
            Self::List => (
                Method::GET,
                format!("/rest/v3/short-urls?searchTerm={slug}"),
                vec![],
            ),
            Self::Edit => (
                Method::PATCH,
                path.into(),
                br#"{"longUrl":"https://probe.invalid/edited"}"#.to_vec(),
            ),
            Self::Delete => (Method::DELETE, path.into(), vec![]),
        };
        request(method, path, body)
    }

    pub(crate) fn isolated(self, status: u16, body: &[u8]) -> bool {
        if self != Self::List {
            // An unauthenticated request proves nothing about author isolation.
            return matches!(status, 403 | 404);
        }
        #[derive(Deserialize)]
        struct Listing {
            #[serde(rename = "shortUrls")]
            urls: Rows,
        }
        #[derive(Deserialize)]
        struct Rows {
            data: Vec<serde::de::IgnoredAny>,
        }
        status == 200
            && serde_json::from_slice::<Listing>(body).is_ok_and(|r| r.urls.data.is_empty())
    }
}

/// The closed adapter exposes no general request, header, listing or visit-data operation.
pub struct Adapter;

impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        &shlink::MANIFEST
    }

    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let origin = origin(input)?;
        let operation = shlink::Operation::parse(input.operation.name, input.params)?;
        let (method, path, body) = match operation {
            shlink::Operation::Create(params) => {
                let _ = params.hosting;
                let expiry = scope(input, &params.long_url, params.expiry_ms)?;
                let slug = alias(input)?;
                let body = serde_json::to_vec(&serde_json::json!({
                    "longUrl":params.long_url,
                    "customSlug":slug,
                    "validUntil":rtk_links::shortener::expiry_text(expiry).map_err(|_| outside())?,
                    "maxVisits":params.max_visits,
                    "tags":tags(&params.tags_json)?,
                    "findIfExists":false,
                    "crawlable":false,
                    "forwardQuery":false,
                }))
                .map_err(|_| outside())?;
                (Method::POST, "/rest/v3/short-urls".into(), body)
            }
            shlink::Operation::Lookup(params) => {
                let _ = params.hosting;
                mapping(input, &params.long_url, params.expiry_ms)?;
                check_slug(&params.slug)?;
                (
                    Method::GET,
                    format!("/rest/v3/short-urls/{}", params.slug),
                    Vec::new(),
                )
            }
            shlink::Operation::Delete(params) => {
                let _ = params.hosting;
                // A journaled attempt is mandatory even for best-effort cleanup.
                alias(input)?;
                let slug = short_slug(&params.short_url, &origin)?;
                (
                    Method::DELETE,
                    format!("/rest/v3/short-urls/{slug}"),
                    Vec::new(),
                )
            }
            shlink::Operation::Health(params) => {
                let _ = params.hosting;
                (Method::GET, "/rest/health".into(), Vec::new())
            }
            probe => {
                let action = match probe {
                    shlink::Operation::ProbeBegin(_) => Action::Begin(alias(input)?),
                    shlink::Operation::ProbeLookup(p) => Action::Test(Probe::Lookup, p.run),
                    shlink::Operation::ProbeVisits(p) => Action::Test(Probe::Visits, p.run),
                    shlink::Operation::ProbeList(p) => Action::Test(Probe::List, p.run),
                    shlink::Operation::ProbeEdit(p) => Action::Test(Probe::Edit, p.run),
                    shlink::Operation::ProbeDelete(p) => Action::Test(Probe::Delete, p.run),
                    shlink::Operation::ProbeReport(p) => Action::Report(p.run),
                    _ => return Err(outside()),
                };
                if input.operation.effect != rtk_types::EffectClass::E1 && input.ext_key.is_none() {
                    return Err(outside());
                }
                return Ok(Plan::Shlink(Shared(action)));
            }
        };
        let http = request(method, path, body);
        if matches!(input.params.get("hosting"), Some(rtk_secrets::policy::Parameter::Text(mode)) if mode == "shared-operator")
        {
            // Only a fixed shared policy can even plan this. There is no caller parameter
            // for conformance and no ordinary HTTP plan a driver could send on its own.
            if !matches!(input.clause.parameters.get("hosting"),
                Some(rtk_secrets::policy::ParameterRule::Enumeration(modes))
                if modes.len() == 1 && modes.contains("shared-operator"))
            {
                return Err(outside());
            }
            return Ok(Plan::Shlink(Shared(Action::Use(http))));
        }
        Ok(Plan::Http(http))
    }

    fn finish(&self, input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        let origin = origin(input)?;
        let operation = shlink::Operation::parse(input.operation.name, input.params)?;
        let StepResult::Http { status, body } = result else {
            return Err(fixed_error());
        };
        if body.len() > self.manifest().max_response_bytes as usize {
            return Err(response_error(input));
        }
        let value = match operation {
            shlink::Operation::Create(params) => {
                let expiry = scope(input, &params.long_url, params.expiry_ms)?;
                let slug = alias(input)?;
                if !(200..300).contains(&status) {
                    return Err(if status >= 500 || status == 409 || status == 400 {
                        unknown()
                    } else {
                        fixed_error()
                    });
                }
                let url = checked_response(
                    body,
                    &origin,
                    &slug,
                    &params.long_url,
                    expiry,
                    params.max_visits,
                    Some(&tags(&params.tags_json)?),
                )
                .map_err(|_| unknown())?;
                serde_json::json!({"short_url":url})
            }
            shlink::Operation::Lookup(params) => {
                let expiry = mapping(input, &params.long_url, params.expiry_ms)?;
                check_slug(&params.slug)?;
                if status == 404
                    || (200..300).contains(&status)
                        && leads_elsewhere(body, &origin, &params.slug, &params.long_url)?
                {
                    serde_json::json!({"found":false,"short_url":""})
                } else if (200..300).contains(&status) {
                    let url = checked_response(
                        body,
                        &origin,
                        &params.slug,
                        &params.long_url,
                        expiry,
                        params.max_visits,
                        None,
                    )?;
                    serde_json::json!({"found":true,"short_url":url})
                } else {
                    return Err(fixed_error());
                }
            }
            shlink::Operation::Delete(params) => {
                alias(input)?;
                short_slug(&params.short_url, &origin)?;
                if !(200..300).contains(&status) && status != 404 {
                    return Err(if status >= 500 || status == 409 {
                        unknown()
                    } else {
                        fixed_error()
                    });
                }
                serde_json::json!({"deleted":true})
            }
            shlink::Operation::Health(_) => {
                serde_json::json!({"version":version(status, body)?})
            }
            _ => return Err(outside()),
        };
        Ok(Finish::Output(shlink::project(
            input.operation.name,
            &value,
        )?))
    }
}

pub(crate) fn version(status: u16, body: &[u8]) -> Result<String> {
    if !(200..300).contains(&status) {
        return Err(fixed_error());
    }
    #[derive(Deserialize)]
    struct Health {
        version: String,
    }
    let health: Health = serde_json::from_slice(body).map_err(|_| fixed_error())?;
    if health.version.is_empty()
        || health.version.len() > 128
        || !health
            .version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(fixed_error());
    }
    Ok(health.version)
}

pub(crate) fn request(method: Method, path: String, body: Vec<u8>) -> HttpPlan {
    let mut headers = vec![(header::ACCEPT, HeaderValue::from_static("application/json"))];
    if !body.is_empty() {
        headers.push((
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        ));
    }
    HttpPlan {
        method,
        path,
        headers,
        body,
        credential: true,
    }
}

const TARGET: &str = "https://probe.invalid/original";

pub(crate) fn disposable(slug: &str, expiry: Timestamp) -> Result<HttpPlan> {
    let body = serde_json::to_vec(&serde_json::json!({
        "longUrl":TARGET, "customSlug":slug, "maxVisits":1, "tags":[],
        "validUntil":rtk_links::shortener::expiry_text(expiry).map_err(|_| outside())?,
        "findIfExists":false, "crawlable":false, "forwardQuery":false,
    }))
    .map_err(|_| outside())?;
    Ok(request(Method::POST, "/rest/v3/short-urls".into(), body))
}

pub(crate) fn intact(body: &[u8], origin: &Origin, slug: &str, expiry: Timestamp) -> bool {
    checked_response(body, origin, slug, TARGET, expiry, 1, Some(&[])).is_ok()
}

fn tags(encoded: &str) -> Result<Vec<String>> {
    if encoded.len() > 8192 {
        return Err(outside());
    }
    let tags: Vec<String> = serde_json::from_str(encoded).map_err(|_| outside())?;
    if tags.len() > 32
        || tags
            .iter()
            .any(|tag| tag.len() > 128 || tag.chars().any(char::is_control))
        || tags.iter().collect::<std::collections::BTreeSet<_>>().len() != tags.len()
        || serde_json::to_string(&tags).map_err(|_| outside())? != encoded
    {
        return Err(outside());
    }
    Ok(tags)
}

fn origin(input: &PlanInput<'_>) -> Result<Origin> {
    if input.domain != "shlink"
        || input.content.is_some()
        || !std::ptr::eq(
            input.operation,
            shlink::MANIFEST.operation(input.operation.name)?,
        )
        || !matches!(&input.clause.form, UseForm::Bound {adapter,operation,domain}
            if adapter=="shlink" && operation==input.operation.name && domain=="shlink")
    {
        return Err(outside());
    }
    let PolicyDestination::Origin { origin, .. } = &input.clause.destination else {
        return Err(outside());
    };
    let parsed = Origin::parse(origin).map_err(|_| outside())?;
    if !parsed.as_str().starts_with("https://") || parsed.as_str() != origin {
        return Err(outside());
    }
    Ok(parsed)
}

fn scope(input: &PlanInput<'_>, long: &str, expiry_ms: i64) -> Result<Timestamp> {
    let expiry = mapping(input, long, expiry_ms)?;
    if expiry <= input.now {
        return Err(outside());
    }
    Ok(expiry)
}

/// The expiry of a mapping as it was asked for. Whether its short URL is gone is asked after the
/// link expired as well.
fn mapping(input: &PlanInput<'_>, long: &str, expiry_ms: i64) -> Result<Timestamp> {
    let public = rtk_links::urls::PublicLinkUrl::parse(long).map_err(|_| outside())?;
    if !public.origin().as_str().starts_with("https://") {
        return Err(outside());
    }
    let expiry = Timestamp::from_millis(u64::try_from(expiry_ms).map_err(|_| outside())?);
    if expiry > input.expires {
        return Err(outside());
    }
    Ok(expiry)
}

fn alias(input: &PlanInput<'_>) -> Result<String> {
    let key = input.ext_key.ok_or_else(outside)?;
    Ok(rtk_links::shortener::custody_alias(&key))
}

fn check_slug(slug: &str) -> Result<()> {
    if slug.len() != 52
        || !slug
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
        || data_encoding::BASE32_NOPAD
            .decode(slug.to_ascii_uppercase().as_bytes())
            .is_err()
    {
        return Err(outside());
    }
    Ok(())
}

fn short_slug<'a>(short: &'a str, origin: &Origin) -> Result<&'a str> {
    let destination = Destination::parse(short).map_err(|_| outside())?;
    if destination.origin() != origin || destination.url() != short {
        return Err(outside());
    }
    let slug = short
        .strip_prefix(origin.as_str())
        .and_then(|path| path.strip_prefix('/'))
        .ok_or_else(outside)?;
    check_slug(slug)?;
    Ok(slug)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    #[serde(default)]
    tags: Option<Vec<String>>,
    short_code: String,
    short_url: String,
    long_url: String,
    meta: Meta,
    has_redirect_rules: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Meta {
    valid_until: String,
    max_visits: i64,
}

/// Whether the name that was asked for certainly has another destination now. The answer says only
/// that: the other destination stays here. Without one, or with redirect rules, nothing is certain.
fn leads_elsewhere(bytes: &[u8], origin: &Origin, slug: &str, long: &str) -> Result<bool> {
    // Whoever changed the destination may have dropped the expiry and the visit limit too.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Leads {
        short_code: String,
        short_url: String,
        long_url: String,
        has_redirect_rules: bool,
    }
    let leads: Leads = serde_json::from_slice(bytes).map_err(|_| fixed_error())?;
    Ok(leads.short_code == slug
        && leads.short_url == format!("{}/{slug}", origin.as_str())
        && !leads.has_redirect_rules
        && leads.long_url != long
        && leads.long_url.parse::<http::Uri>().is_ok_and(|other| {
            matches!(other.scheme_str(), Some("http" | "https")) && other.host().is_some()
        }))
}

fn checked_response(
    bytes: &[u8],
    origin: &Origin,
    slug: &str,
    long: &str,
    expiry: Timestamp,
    max_visits: i64,
    expected_tags: Option<&[String]>,
) -> Result<String> {
    let response: Response = serde_json::from_slice(bytes).map_err(|_| fixed_error())?;
    let expected = format!("{}/{slug}", origin.as_str());
    if response.short_code != slug
        || response.short_url != expected
        || response.long_url != long
        || response.meta.max_visits != max_visits
        || expected_tags.is_some_and(|tags| response.tags.as_deref() != Some(tags))
        || response.has_redirect_rules
        || !rtk_links::shortener::expiry_matches(&response.meta.valid_until, expiry)
            .map_err(|_| fixed_error())?
    {
        return Err(fixed_error());
    }
    if let Some(run) = slug.strip_prefix("probe-") {
        check_slug(run)?;
    } else {
        short_slug(&expected, origin)?;
    }
    Ok(expected)
}

fn response_error(input: &PlanInput<'_>) -> Error {
    if input.operation.effect == rtk_types::EffectClass::E1 {
        fixed_error()
    } else {
        unknown()
    }
}

fn unknown() -> Error {
    Error::new(
        Outcome::OutcomeUnknown { reason: None },
        "shortener response ambiguous",
    )
}
