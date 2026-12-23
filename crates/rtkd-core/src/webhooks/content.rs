//! How a message reads to a webhook's sink (PRD §17.3 "Egress webhook": "the message rendered as
//! plaintext"). Whatever a member said leaves as words. A secret leaves as its handle, a file as a
//! locator, and what is protocol between endpoints, or sealed to someone else, does not leave.
use rtk_proto::{ApprovalDecision, Payload, ReactionToken, ResultStatus};
use rtk_types::{Kind, SecretHandleId};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

#[derive(Serialize, Deserialize)]
pub(super) enum Rendered {
    Words(String),
    /// A secret is only ever its handle (§17.3, §7.11).
    Secret(SecretHandleId),
}

/// Whether a message of `kind` is something said, rather than traffic between endpoints (controls,
/// receipts, checkpoints) or content addressed past the space (reports, introductions, joins).
pub(super) fn said(kind: &Kind) -> bool {
    !matches!(
        kind,
        Kind::Control
            | Kind::Checkpoint
            | Kind::Receipt
            | Kind::Report
            | Kind::Introduction
            | Kind::JoinRequest
    )
}

/// Bytes that are text as text, and any other as base64 that says so.
fn bytes(value: &[u8]) -> String {
    match std::str::from_utf8(value) {
        Ok(text)
            if !text.contains(|c: char| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) =>
        {
            text.to_owned()
        }
        _ => format!("base64:{}", data_encoding::BASE64.encode(value)),
    }
}
/// Typed arguments and results: JSON where they were sealed as JSON, and otherwise canonical RCE,
/// which only their operation can read.
fn typed(name: &str, value: &[u8]) -> String {
    if value.is_empty() {
        String::new()
    } else if let Some(json) = rtk_sdk::decode_json(value) {
        format!("\n{name}: {json}")
    } else {
        format!("\n{name} (RCE): {}", data_encoding::BASE64.encode(value))
    }
}

pub(super) fn render(payload: Payload) -> Option<Rendered> {
    let words = match payload {
        Payload::Text(text) => text.text,
        Payload::Secret(secret) => return Some(Rendered::Secret(secret.handle.id())),
        Payload::Notice(notice) => format!(
            "{}\nscope: {}\nexpires: {}",
            notice.text,
            notice.scope,
            rtk_webhooks::cloudevents::format_timestamp(notice.expiry).ok()?
        ),
        Payload::Progress(progress) => format!("{}\nrequest: {}", progress.note, progress.request),
        Payload::Request(request) => format!(
            "requests {}\ndeadline: {}{}",
            request.op,
            rtk_webhooks::cloudevents::format_timestamp(request.deadline).ok()?,
            typed("arguments", &request.args)
        ),
        Payload::Result(result) => format!(
            "request {}: {}{}",
            result.request,
            match result.status {
                ResultStatus::Completed => "completed".to_owned(),
                ResultStatus::Failed(outcome) => outcome.to_string(),
            },
            typed("result", &result.output)
        ),
        Payload::DefectReport(report) => {
            let mut words = format!(
                "defect in {}\nobserved: {}\nexpected: {}",
                report.target, report.observed, report.expected
            );
            for step in &report.steps {
                let _ = write!(words, "\nstep: {step}");
            }
            words
        }
        Payload::Interrupt(interrupt) => format!("asks for a stop: {}", interrupt.reason),
        Payload::Reaction(reaction) => format!(
            "{} to message {}",
            match reaction.token {
                ReactionToken::Agree => "agree",
                ReactionToken::Disagree => "disagree",
                ReactionToken::Seen => "seen",
                ReactionToken::Done => "done",
                ReactionToken::Question => "question",
                ReactionToken::Thanks => "thanks",
            },
            reaction.target.seq.0
        ),
        Payload::ApprovalRequest(ask) => format!(
            "asks for approval of {}\nrequest: {}{}",
            ask.op,
            ask.request_id,
            typed("arguments", &ask.args)
        ),
        Payload::Approval(approval) => format!(
            "{} {}\nrequest: {}",
            match approval.statement.decision {
                ApprovalDecision::Approve => "approves",
                ApprovalDecision::Reject => "rejects",
            },
            approval.statement.op_id,
            approval.statement.request_id
        ),
        Payload::State(write) => format!(
            "{} = {}",
            write.register,
            rtk_sdk::decode_json(&write.value)
                .map_or_else(|| bytes(&write.value), |json| json.to_string())
        ),
        Payload::External(external) => external_words(&external)?,
        Payload::Extension { kind, body } => format!("{kind}: {}", bytes(&body)),
        Payload::Control(_)
        | Payload::Checkpoint(_)
        | Payload::Receipt(_)
        | Payload::Report(_)
        | Payload::Introduction(_)
        | Payload::JoinRequest(_) => return None,
    };
    Some(Rendered::Words(words))
}
/// What came from outside, with who vouches for it, so that a sink is told no more than the space.
fn external_words(external: &rtk_proto::ExternalPayload) -> Option<String> {
    if external.source.starts_with("ratatoskr:space/") {
        return rtk_codec::from_slice::<rtk_sdk::DerivedContent>(&external.content)
            .ok()?
            .text()
            .ok()?;
    }
    let (body, provenance) = rtk_sdk::outside(external)?;
    Some(format!(
        "{}\nfrom {} ({provenance})",
        bytes(&body),
        external.source
    ))
}
