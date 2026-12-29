//! Provider-key custody and token caps (§14.3, SEC-14.3-CREDENTIAL-PROXY). Requests use
//! OpenAI Chat Completions or Anthropic Messages JSON. Streaming is disabled so a complete,
//! bounded response and its usage can be recorded before release. The authenticated gate
//! supplies a durable rtk-delivery reservation; it settles from the returned provider usage,
//! retaining the full reservation on `outcome-unknown` as rtk-delivery requires.
use super::schema::{AdapterManifest, anthropic, fixed_error, openai, outside};
use super::{BoundAdapter, Finish, HttpPlan, Plan, PlanInput, StepResult};
use crate::{Error, Result};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub use crate::model::ModelReservation;

/// Credential-free conversation supplied as the use's content, bound by `content_sha256`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conversation {
    pub messages: Vec<Message>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub text: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    User,
    Assistant,
}

pub(crate) fn adapters() -> Vec<Arc<dyn BoundAdapter>> {
    vec![
        Arc::new(Adapter(&openai::MANIFEST)),
        Arc::new(Adapter(&anthropic::MANIFEST)),
    ]
}
struct Adapter(&'static AdapterManifest);
impl BoundAdapter for Adapter {
    fn manifest(&self) -> &'static AdapterManifest {
        self.0
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        let (model, requested, reservation_digest) = if self.0.id == "openai" {
            let openai::Operation::Generate(p) =
                openai::Operation::parse(input.operation.name, input.params)?;
            (p.model, p.max_tokens, p.reservation_sha256)
        } else {
            let anthropic::Operation::Generate(p) =
                anthropic::Operation::parse(input.operation.name, input.params)?;
            (p.model, p.max_tokens, p.reservation_sha256)
        };
        let reservation = input
            .model_reservation
            .ok_or_else(|| Error::from(Outcome::BudgetDenied))?;
        if reservation.digest()? != reservation_digest {
            return Err(Outcome::BudgetDenied.into());
        }
        let limit = (requested as u64).min(reservation.output_limit());
        if limit == 0 {
            return Err(Outcome::BudgetDenied.into());
        }
        let conversation: Conversation = rtk_codec::from_slice_with_limits(
            input.content.ok_or_else(outside)?,
            rtk_codec::Limits {
                max_size: 262144,
                max_depth: 8,
                max_seq_len: 1024,
            },
        )
        .map_err(|_| outside())?;
        if conversation.messages.is_empty() || conversation.messages.len() > 256 {
            return Err(outside());
        }
        let messages: Vec<_> = conversation
            .messages
            .into_iter()
            .map(|m| serde_json::json!({ "role": m.role, "content": m.text }))
            .collect();
        let mut headers = vec![(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/json"),
        )];
        if let Some(reference) = reservation.usage_reference {
            headers.push((
                http::HeaderName::from_static("x-rtk-usage-reference"),
                http::HeaderValue::from_str(&data_encoding::HEXLOWER.encode(&reference))
                    .map_err(|_| outside())?,
            ));
        }
        if self.0.id == "anthropic" {
            headers.push((
                http::HeaderName::from_static("anthropic-version"),
                http::HeaderValue::from_static("2023-06-01"),
            ));
        }
        let body = serde_json::to_vec(&serde_json::json!({ "model": model, "messages": messages, "max_tokens": limit, "stream": false })).map_err(|_| outside())?;
        Ok(Plan::Http(HttpPlan {
            method: http::Method::POST,
            path: if self.0.id == "openai" {
                "/v1/chat/completions"
            } else {
                "/v1/messages"
            }
            .into(),
            headers,
            body,
            credential: true,
        }))
    }
    fn finish(&self, input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        let StepResult::Http {
            status: 200..=299,
            body,
        } = result
        else {
            return Err(fixed_error());
        };
        let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| fixed_error())?;
        let usage = value.get("usage").ok_or_else(fixed_error)?;
        let (text, input_tokens, output_tokens) = if self.0.id == "openai" {
            let choices = value
                .get("choices")
                .and_then(|v| v.as_array())
                .ok_or_else(fixed_error)?;
            if choices.len() != 1 {
                return Err(fixed_error());
            }
            let text = choices
                .first()
                .and_then(|v| v.get("message"))
                .and_then(|v| v.get("content"))
                .and_then(|v| v.as_str())
                .ok_or_else(fixed_error)?
                .to_owned();
            (
                text,
                usage.get("prompt_tokens"),
                usage.get("completion_tokens"),
            )
        } else {
            let content = value
                .get("content")
                .and_then(|v| v.as_array())
                .ok_or_else(fixed_error)?;
            let mut text = String::new();
            for block in content {
                if block.get("type").and_then(|v| v.as_str()) != Some("text") {
                    return Err(fixed_error());
                }
                text.push_str(
                    block
                        .get("text")
                        .and_then(|v| v.as_str())
                        .ok_or_else(fixed_error)?,
                );
            }
            (text, usage.get("input_tokens"), usage.get("output_tokens"))
        };
        let input_tokens = input_tokens
            .and_then(|v| v.as_u64())
            .ok_or_else(fixed_error)?;
        let output_tokens = output_tokens
            .and_then(|v| v.as_u64())
            .ok_or_else(fixed_error)?;
        let requested = match input.params.get("max_tokens") {
            Some(rtk_secrets::policy::Parameter::Integer(n)) if *n > 0 => *n as u64,
            _ => return Err(fixed_error()),
        };
        if input
            .model_reservation
            .is_none_or(|r| output_tokens > r.output_limit().min(requested))
        {
            return Err(Error::unknown("provider exceeded token reservation"));
        }
        let projection = serde_json::json!({ "text": text, "input_tokens": input_tokens, "output_tokens": output_tokens });
        let mut projection = if self.0.id == "openai" {
            openai::project("generate", &projection)?
        } else {
            anthropic::project("generate", &projection)?
        };
        if input.model_reservation.is_some_and(|r| r.unpriced) {
            projection.unpriced();
        }
        Ok(Finish::Output(projection))
    }
}
