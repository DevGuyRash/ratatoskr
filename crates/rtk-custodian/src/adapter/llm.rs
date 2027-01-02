//! Provider-key custody and token caps (§14.3, SEC-14.3-CREDENTIAL-PROXY). Requests use
//! OpenAI Chat Completions or Anthropic Messages JSON. Provider streams stay inside the custodian
//! until a bounded response and final token counts have been checked. The authenticated gate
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
    /// Ask the provider for a capped event stream. Only a verified final projection is released.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stream: bool,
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
        let conversation = conversation(input)?;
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
        let mut request = serde_json::json!({ "model": model, "messages": messages, "stream": conversation.stream });
        if self.0.id == "openai" {
            // Reasoning models refuse the older `max_tokens`. This limit covers their reasoning too.
            request["max_completion_tokens"] = limit.into();
            // The price table states one price for the model. Without this the provider would
            // charge for whichever tier its account is set to.
            request["service_tier"] = "default".into();
            if conversation.stream {
                request["stream_options"] = serde_json::json!({"include_usage": true});
            }
        } else {
            request["max_tokens"] = limit.into();
        }
        let body = serde_json::to_vec(&request).map_err(|_| outside())?;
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
        let value: serde_json::Value = if conversation(input)?.stream {
            stream_response(self.0.id, body)
                .ok_or_else(|| Error::unknown("provider stream incomplete"))?
        } else {
            serde_json::from_slice(body).map_err(|_| fixed_error())?
        };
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
                match block.get("type").and_then(|v| v.as_str()) {
                    Some("text") => {}
                    // Current models think unless told otherwise. `output_tokens` counts it.
                    Some(kind) if is_thinking(kind) => continue,
                    _ => return Err(fixed_error()),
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

fn conversation(input: &PlanInput<'_>) -> Result<Conversation> {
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
    Ok(conversation)
}

/// A block that carries a model's reasoning, or its sealed form. Nothing of it is released.
fn is_thinking(kind: &str) -> bool {
    matches!(kind, "thinking" | "redacted_thinking")
}

/// The HTTP reader already bounds the entire stream by the schema response cap.
/// Accept one JSON data line per event. Assemble only text and final usage into
/// the same shape as a non-streaming response, for the same limit and projection.
fn stream_response(provider: &str, body: &[u8]) -> Option<serde_json::Value> {
    let mut text = String::new();
    let mut input = None;
    let mut output = None;
    let mut ended = false;
    // The open content block, and whether it is the model's reasoning.
    let mut block = None;
    for line in std::str::from_utf8(body).ok()?.lines() {
        if line.is_empty() || line.starts_with(':') || line.starts_with("event:") {
            continue;
        }
        if ended {
            return None;
        }
        let data = line.strip_prefix("data:")?.trim();
        if provider == "openai" && data == "[DONE]" {
            ended = true;
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(data).ok()?;
        if provider == "openai" {
            if input.is_some() || !value["error"].is_null() {
                return None;
            }
            match value["choices"].as_array()?.as_slice() {
                [choice] if value["usage"].is_null() => {
                    let delta = choice.get("delta")?;
                    if !delta["content"].is_null() {
                        text.push_str(delta["content"].as_str()?);
                    }
                }
                [] => {
                    input = Some(value["usage"]["prompt_tokens"].as_u64()?);
                    output = Some(value["usage"]["completion_tokens"].as_u64()?);
                }
                _ => return None,
            }
        } else {
            match value["type"].as_str()? {
                "ping" => {}
                "message_start" if input.is_none() => {
                    input = Some(value["message"]["usage"]["input_tokens"].as_u64()?);
                }
                "content_block_start" if input.is_some() && output.is_none() && block.is_none() => {
                    let start = value.get("content_block")?;
                    let thinking = is_thinking(start["type"].as_str()?);
                    if !thinking {
                        if start["type"] != "text" {
                            return None;
                        }
                        text.push_str(start["text"].as_str()?);
                    }
                    block = Some(thinking);
                }
                "content_block_delta" if block == Some(true) => {}
                "content_block_delta"
                    if block == Some(false) && value["delta"]["type"] == "text_delta" =>
                {
                    text.push_str(value["delta"]["text"].as_str()?);
                }
                "content_block_stop" if block.is_some() => block = None,
                "message_delta" if input.is_some() && output.is_none() && block.is_none() => {
                    output = Some(value["usage"]["output_tokens"].as_u64()?);
                }
                "message_stop" if output.is_some() => ended = true,
                _ => return None,
            }
        }
    }
    if !ended {
        return None;
    }
    let (input, output) = (input?, output?);
    Some(if provider == "openai" {
        serde_json::json!({"choices":[{"message":{"content":text}}],
            "usage":{"prompt_tokens":input,"completion_tokens":output}})
    } else {
        serde_json::json!({"content":[{"type":"text","text":text}],
            "usage":{"input_tokens":input,"output_tokens":output}})
    })
}

#[cfg(test)]
mod tests {
    use super::stream_response;
    proptest::proptest! {
        #[test]
        fn arbitrary_streams_only_yield_complete_usage(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
            for provider in ["openai","anthropic"] {
                if let Some(response) = stream_response(provider, &bytes) {
                    proptest::prop_assert!(response["usage"].is_object());
                }
            }
        }
    }
}
