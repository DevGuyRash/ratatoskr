//! A shlink REST conformance fake (§13.7, §21.2, E5), including author-key isolation.
//! The version is explicitly a fake, not evidence for any deployed shlink release.

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use rtk_types::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
};
use zeroize::Zeroizing;

use crate::{TestCa, https::HttpsServer};

pub struct ShortenerFake {
    server: HttpsServer,
    state: Arc<Mutex<Inner>>,
}

/// Exactly one ownership check the fake should fail (Appendix E5).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CrossAuthorAccess {
    Lookup,
    Visits,
    List,
    Edit,
    Delete,
}

struct Inner {
    cross_author: Option<CrossAuthorAccess>,
    authenticated: u64,
    origin: String,
    version: String,
    now: Timestamp,
    urls: BTreeMap<String, Entry>,
}

struct Entry {
    owner: Zeroizing<Vec<u8>>,
    request: Create,
    visits: u32,
    wrong_origin: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Create {
    long_url: String,
    custom_slug: String,
    valid_until: String,
    max_visits: u32,
    #[serde(default)]
    tags: Vec<String>,
}

impl Entry {
    fn response(&self, origin: &str) -> Value {
        json!({"shortCode": self.request.custom_slug, "shortUrl": format!("{origin}/{}", self.request.custom_slug),
            "longUrl": self.request.long_url, "meta": {"validUntil": self.request.valid_until, "maxVisits": self.request.max_visits},
            "tags": self.request.tags, "visitsCount": self.visits, "hasRedirectRules": self.wrong_origin.is_some()})
    }
}

impl ShortenerFake {
    /// Any nonempty X-Api-Key represents one author; all five E5 isolation probes apply.
    pub async fn start(ca: &TestCa, now: Timestamp) -> Self {
        let state = Arc::new(Mutex::new(Inner {
            cross_author: None,
            authenticated: 0,
            origin: String::new(),
            version: "rtk-shlink-fake/1".into(),
            now,
            urls: BTreeMap::new(),
        }));
        let server =
            HttpsServer::start(ca, Router::new().fallback(serve).with_state(state.clone())).await;
        state.lock().unwrap_or_else(PoisonError::into_inner).origin = server.base_url();
        Self { server, state }
    }

    pub fn url(&self) -> String {
        self.server.base_url()
    }

    pub fn allow_cross_author(&self, access: CrossAuthorAccess) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cross_author = Some(access);
    }

    /// Count calls carrying the credential without exposing any header to the test.
    pub fn authenticated_requests(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .authenticated
    }

    pub fn set_version(&self, version: &str) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .version = version.into();
    }

    pub fn spki(&self) -> [u8; 32] {
        self.server.spki()
    }

    pub fn set_now(&self, now: Timestamp) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .now = now;
    }

    /// Simulate a malicious operator redirecting an existing slug to a different origin.
    /// Unlike the create/edit API, a hostile Location may use HTTP or carry a fragment.
    /// Returns false for an unknown slug or a value invalid as an HTTP header.
    pub fn redirect_to(&self, slug: &str, target: &str) -> bool {
        if axum::http::HeaderValue::from_str(target).is_err() {
            return false;
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = state.urls.get_mut(slug) else {
            return false;
        };
        entry.wrong_origin = Some(target.into());
        true
    }
}

fn valid_url(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none()
    })
}

fn expiry(value: &str) -> Option<u64> {
    let date =
        time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()?;
    u64::try_from(date.unix_timestamp()).ok()?.checked_mul(1000)
}

fn json_response(status: StatusCode, value: Value) -> Response {
    (
        status,
        [("content-type", "application/json")],
        value.to_string(),
    )
        .into_response()
}

async fn serve(
    State(state): State<Arc<Mutex<Inner>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
    if headers.contains_key("x-api-key") {
        state.authenticated += 1;
    }
    let path = uri.path();
    if path == "/rest/health" && method == Method::GET {
        return json_response(
            StatusCode::OK,
            json!({"status": "pass", "version": state.version}),
        );
    }
    if !path.starts_with("/rest/") {
        if method != Method::GET && method != Method::HEAD {
            return StatusCode::METHOD_NOT_ALLOWED.into_response();
        }
        let now = state.now.as_millis();
        let Some(entry) = state.urls.get_mut(path.trim_start_matches('/')) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if expiry(&entry.request.valid_until).is_none_or(|until| until <= now)
            || entry.visits >= entry.request.max_visits
        {
            return StatusCode::NOT_FOUND.into_response();
        }
        if method == Method::GET {
            entry.visits += 1;
        }
        let location = entry
            .wrong_origin
            .as_deref()
            .unwrap_or(&entry.request.long_url);
        return (StatusCode::FOUND, [("location", location)]).into_response();
    }
    let Some(key) = headers.get("x-api-key").filter(|key| !key.is_empty()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let owner = key.as_bytes();
    if path == "/rest/v3/short-urls" {
        if method == Method::POST {
            let Ok(request) = serde_json::from_slice::<Create>(&body) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            if !valid_url(&request.long_url)
                || request.custom_slug.is_empty()
                || request.custom_slug.len() > 128
                || !request
                    .custom_slug
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                || request.max_visits == 0
                || expiry(&request.valid_until).is_none_or(|until| until <= state.now.as_millis())
            {
                return StatusCode::BAD_REQUEST.into_response();
            }
            if state.urls.contains_key(&request.custom_slug) {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({"type": "https://shlink.io/api/error/non-unique-slug"}),
                );
            }
            let entry = Entry {
                owner: Zeroizing::new(owner.to_vec()),
                request,
                visits: 0,
                wrong_origin: None,
            };
            let response = entry.response(&state.origin);
            state.urls.insert(entry.request.custom_slug.clone(), entry);
            return json_response(StatusCode::OK, response);
        }
        if method == Method::GET {
            let search = url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
                .find(|(key, _)| key == "searchTerm")
                .map(|(_, value)| value.into_owned());
            let rows: Vec<_> = state
                .urls
                .values()
                .filter(|entry| {
                    (entry.owner.as_slice() == owner
                        || state.cross_author == Some(CrossAuthorAccess::List))
                        && search
                            .as_ref()
                            .is_none_or(|search| entry.request.custom_slug.contains(search))
                })
                .map(|entry| entry.response(&state.origin))
                .collect();
            return json_response(StatusCode::OK, json!({"shortUrls": {"data": rows}}));
        }
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(suffix) = path.strip_prefix("/rest/v3/short-urls/") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (slug, visits) = suffix
        .strip_suffix("/visits")
        .map_or((suffix, false), |slug| (slug, true));
    let allowed = match state.cross_author {
        Some(CrossAuthorAccess::Lookup) => !visits && method == Method::GET,
        Some(CrossAuthorAccess::Visits) => visits && method == Method::GET,
        Some(CrossAuthorAccess::Edit) => !visits && method == Method::PATCH,
        Some(CrossAuthorAccess::Delete) => !visits && method == Method::DELETE,
        _ => false,
    };
    let Some(entry) = state
        .urls
        .get(slug)
        .filter(|entry| entry.owner.as_slice() == owner || allowed)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if visits {
        return if method == Method::GET {
            json_response(
                StatusCode::OK,
                json!({"visits": {"data": [], "pagination": {"totalItems": entry.visits}}}),
            )
        } else {
            StatusCode::METHOD_NOT_ALLOWED.into_response()
        };
    }
    match method {
        Method::GET => json_response(StatusCode::OK, entry.response(&state.origin)),
        Method::DELETE => {
            state.urls.remove(slug);
            StatusCode::NO_CONTENT.into_response()
        }
        Method::PATCH => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Edit {
                long_url: String,
            }
            let Ok(edit) = serde_json::from_slice::<Edit>(&body) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            if !valid_url(&edit.long_url) {
                return StatusCode::BAD_REQUEST.into_response();
            }
            if let Some(entry) = state.urls.get_mut(slug) {
                entry.request.long_url = edit.long_url;
            }
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}
