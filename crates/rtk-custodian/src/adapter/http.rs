//! The bound-use HTTP adapter framework (§7.11 "bound-use adapter (general HTTP)").
//!
//! Each HTTP adapter's operations fix the method, the URL template (typed path parameters
//! only) and the JSON body built from typed parameters; the origin is the policy's pinned
//! destination. The custodian sends the request through rtk-net (normalized destination, every
//! DNS answer validated, pinned address, no redirects, size and time caps) and places the
//! credential in the one header the manifest names. A response that is not 2xx JSON matching
//! the operation's generated projection becomes the one fixed typed error; raw error bodies
//! never return. The generated HTTP adapters call `plan` and `finish`; a build with the
//! framework but no HTTP adapter schema leaves them unused.
#![allow(dead_code)]
use super::schema::{fixed_error, outside};
use super::{Finish, HttpPlan, Plan, PlanInput, Projection, StepResult};
use crate::error::Result;
use ::http::{HeaderName, HeaderValue, Method, header};
use rtk_types::EffectClass;

/// The request header carrying a journaled E2/E3 use's external idempotency key.
pub const IDEMPOTENCY_KEY: &str = "idempotency-key";

/// The request header carrying the claim generation of such a use. A system that checks fences
/// refuses whoever held an earlier claim (§10.4).
pub const FENCING_TOKEN: &str = "fencing-token";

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
        if let Some(fence) = input.fence {
            headers.push((HeaderName::from_static(FENCING_TOKEN), fence.0.into()));
        }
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

/// Appendix G: an order lists at most fifty items. A longer list or anything else in it is refused
/// whole, like every answer outside the reviewed projection.
#[cfg(all(test, feature = "adapter-reference"))]
#[test]
fn an_orders_items_are_bounded() {
    let project = |items: serde_json::Value| {
        let order = serde_json::json!({
            "id": "o1", "status": "paid", "total_cents": 1, "items": items, "request_id": "r1",
        });
        crate::adapter::schema::acme_http::project("get_order", &order)
    };
    let fifty = vec!["sku"; 50];
    let accepted = project(fifty.clone().into()).unwrap();
    assert_eq!(accepted.release(|name| name == "items"), {
        serde_json::to_vec(&serde_json::json!({"items": fifty})).unwrap()
    });
    for refused in [
        vec!["sku"; 51].into(),
        vec!["s".repeat(33)].into(),
        serde_json::json!([1]),
        serde_json::json!("sku"),
    ] {
        assert!(project(refused).is_err());
    }
    // What two keys got is compared as a list, never as one joined text.
    let list = |items: &[&str]| {
        project(serde_json::json!(items))
            .unwrap()
            .canonical_fields()["items"]
            .clone()
    };
    assert_ne!(list(&["a", "b"]), list(&["a\",\"b"]));
}

/// PRD §15.3 W8 component costs without the network, approval, or process startup.
#[cfg(all(test, feature = "adapter-reference"))]
#[test]
fn w8_response_costs() {
    use crate::{adapter::schema::acme_http, scrub::Scrubber};
    use std::{hint::black_box, time::Instant};

    fn measure(bytes: usize, name: &str, mut work: impl FnMut()) {
        let count = if cfg!(debug_assertions) { 3 } else { 1000 };
        let mut samples = Vec::with_capacity(count);
        work();
        for _ in 0..count {
            let start = Instant::now();
            work();
            samples.push(start.elapsed().as_nanos());
        }
        samples.sort_unstable();
        eprintln!(
            "{}",
            serde_json::json!({
                "workload":"W8", "operation":name, "bytes":bytes, "n":count,
                "debug":cfg!(debug_assertions),
                "p50_ns":samples[count.div_ceil(2)-1],
                "p99_ns":samples[(count*99).div_ceil(100)-1]
            })
        );
    }

    for bytes in [256, 4096, 16_384] {
        let mut body = br#"{"authorized":true}"#.to_vec();
        body.resize(bytes, b' ');
        let scrubber = Scrubber::new(&[0x37; 32]);
        let check = scrubber.scrub(&body, b"handle");
        assert_eq!(check, (body.clone(), false));
        measure(bytes, "contained-body-scrub", || {
            black_box(scrubber.scrub(black_box(&body), b"handle"));
        });

        let mut response = format!(
            r#"{{"id":"w8-{bytes}","status":"paid","total_cents":4200,"items":["sku-1"],"request_id":"r1"}}"#
        )
        .into_bytes();
        response.resize(bytes, b' ');
        let project = || {
            let value = serde_json::from_slice(black_box(&response)).unwrap();
            acme_http::project("get_order", &value).unwrap()
        };
        assert_eq!(project().operation(), "get_order");
        measure(bytes, "bound-json-decode-and-project", || {
            black_box(project());
        });
    }
}
