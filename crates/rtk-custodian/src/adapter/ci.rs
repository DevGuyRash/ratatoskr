//! CI runners, GitHub Actions first (PRD §25 E1 queue 7, §17.5 "CI runners", §7.11 bound uses).
//! A dispatch runs a creator-pinned workflow of a creator-pinned repository on a ref; a read
//! returns one workflow run's typed status; a cancellation requests a run's cancellation. The
//! token goes only in the `authorization` header toward the pinned API origin; no workflow input,
//! log, artifact or secret operation exists, and a raw error body never returns.
use super::schema::{AdapterManifest, fixed_error, github_actions, outside};
use super::{BoundAdapter, Finish, HttpPlan, Plan, PlanInput, StepResult};
use crate::Result;
use http::{HeaderName, HeaderValue, Method, header};

/// The REST API version the requests and projections follow.
const API_VERSION: &str = "2022-11-28";

pub(crate) struct Adapter;

/// A git ref a workflow may be dispatched on: a branch or tag name, or a full `refs/` name,
/// of the characters git allows without escaping and none of its forbidden sequences.
fn valid_ref(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
        && !name.starts_with(['/', '-', '.'])
        && !name.ends_with(['/', '.'])
        && !name.contains("..")
        && !name.contains("//")
        && !name.contains("/.")
        && !name.ends_with(".lock")
}

fn repository(owner: &str, repo: &str) -> String {
    format!(
        "/repos/{}/{}/actions",
        super::schema::encode_segment(owner),
        super::schema::encode_segment(repo)
    )
}

impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        &github_actions::MANIFEST
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let mut headers = vec![
            (
                header::ACCEPT,
                HeaderValue::from_static("application/vnd.github+json"),
            ),
            (
                HeaderName::from_static("x-github-api-version"),
                HeaderValue::from_static(API_VERSION),
            ),
        ];
        let (method, path, body) =
            match github_actions::Operation::parse(input.operation.name, input.params)? {
                github_actions::Operation::Dispatch(p) => {
                    if !valid_ref(&p.r#ref) {
                        return Err(outside());
                    }
                    headers.push((
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    ));
                    (
                        Method::POST,
                        format!(
                            "{}/workflows/{}/dispatches",
                            repository(&p.owner, &p.repo),
                            super::schema::encode_segment(&p.workflow)
                        ),
                        serde_json::to_vec(&serde_json::json!({ "ref": p.r#ref }))
                            .map_err(|_| outside())?,
                    )
                }
                github_actions::Operation::GetRun(p) => (
                    Method::GET,
                    format!("{}/runs/{}", repository(&p.owner, &p.repo), p.run_id),
                    Vec::new(),
                ),
                github_actions::Operation::CancelRun(p) => (
                    Method::POST,
                    format!("{}/runs/{}/cancel", repository(&p.owner, &p.repo), p.run_id),
                    Vec::new(),
                ),
            };
        Ok(Plan::Http(HttpPlan {
            method,
            path,
            headers,
            body,
            credential: true,
        }))
    }
    fn finish(&self, input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        let StepResult::Http { status, body } = result else {
            return Err(fixed_error());
        };
        let projection = match github_actions::Operation::parse(input.operation.name, input.params)?
        {
            // A dispatch is accepted with 204 No Content, a cancellation with 202 Accepted.
            github_actions::Operation::Dispatch(_) if status == 204 => {
                serde_json::json!({ "outcome": "dispatched" })
            }
            github_actions::Operation::CancelRun(_) if status == 202 => {
                serde_json::json!({ "outcome": "cancel-requested" })
            }
            github_actions::Operation::GetRun(p) if status == 200 => {
                let run: serde_json::Value =
                    serde_json::from_slice(body).map_err(|_| fixed_error())?;
                if run["id"].as_i64() != Some(p.run_id) {
                    return Err(fixed_error());
                }
                let head_sha = run["head_sha"].as_str().ok_or_else(fixed_error)?;
                if head_sha.len() != 40
                    || !head_sha
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                {
                    return Err(fixed_error());
                }
                serde_json::json!({
                    "id": run["id"],
                    "status": run["status"],
                    // A run that has not finished has no conclusion yet.
                    "conclusion": if run["conclusion"].is_null() { serde_json::json!("none") } else { run["conclusion"].clone() },
                    "run_number": run["run_number"],
                    "event": run["event"],
                    "head_sha": head_sha,
                })
            }
            _ => return Err(fixed_error()),
        };
        Ok(Finish::Output(github_actions::project(
            input.operation.name,
            &projection,
        )?))
    }
}
