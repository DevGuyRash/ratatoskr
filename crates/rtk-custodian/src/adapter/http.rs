//! The bound-use HTTP adapter framework (§7.11 "bound-use adapter (general HTTP)").
//!
//! Each HTTP adapter's operations fix the method, the URL template (typed path parameters
//! only) and the JSON body built from typed parameters; the origin is the policy's pinned
//! destination. The custodian sends the request through rtk-net (normalized destination, every
//! DNS answer validated, pinned address, no redirects, size and time caps) and places the
//! credential in the one header the manifest names. A response that is not 2xx JSON matching
//! the operation's generated projection becomes the one fixed typed error; raw error bodies
//! never return. The generated HTTP adapters call [`plan`] and [`finish`]; a build with the
//! framework but no HTTP adapter schema leaves them unused.
#![allow(dead_code)]
use super::schema::{fixed_error, outside};
use super::{Finish, HttpPlan, Plan, PlanInput, Projection, StepResult};
use crate::error::Result;
use ::http::{HeaderName, HeaderValue, Method, header};
use rtk_types::EffectClass;

/// The request header carrying a journaled E2/E3 use's external idempotency key.
pub const IDEMPOTENCY_KEY: &str = "idempotency-key";

/// Build an operation's request from its generated path and body.
pub(crate) fn plan(
    input: &PlanInput<'_>,
    path: String,
    json: Option<serde_json::Value>,
) -> Result<Plan> {
    let http = input.operation.http.ok_or_else(outside)?;
    let method = Method::from_bytes(http.method.as_bytes()).map_err(|_| outside())?;
    let mut headers = vec![(header::ACCEPT, HeaderValue::from_static("application/json"))];
    let body = match json {
        Some(value) => {
            headers.push((
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ));
            serde_json::to_vec(&value).map_err(|_| outside())?
        }
        None => Vec::new(),
    };
    if input.operation.effect != EffectClass::E1
        && let Some(key) = input.ext_key
    {
        let value = HeaderValue::from_str(&data_encoding::HEXLOWER.encode(&key.0))
            .map_err(|_| outside())?;
        headers.push((HeaderName::from_static(IDEMPOTENCY_KEY), value));
    }
    Ok(Plan::Http(HttpPlan {
        method,
        path,
        headers,
        body,
        credential: true,
    }))
}

/// Project a destination response through the operation's generated type.
pub(crate) fn finish(
    input: &PlanInput<'_>,
    result: StepResult<'_>,
    project: fn(&str, &serde_json::Value) -> Result<Projection>,
) -> Result<Finish> {
    match result {
        StepResult::Http { status, body } if (200..300).contains(&status) => {
            let value: serde_json::Value =
                serde_json::from_slice(body).map_err(|_| fixed_error())?;
            Ok(Finish::Output(project(input.operation.name, &value)?))
        }
        _ => Err(fixed_error()),
    }
}
