//! Shared surface contracts for PRD §6.5, §17.2–17.5, §21.1, §21.5 and §23.4.
//!
//! [`operations`] is the sole catalogue for CLI, local HTTP, MCP and gateway adapters.
//! Each [`OperationSpec`] binds a stable ID, typed arguments/results, outcome families
//! and a capability-identified JSON schema. [`ops`] supplies the compile-time operation
//! markers for compile-time request/result pairing. [`Request`] is the corresponding
//! dispatch enum. Schemas are generated from those same DTOs.
//!
//! This crate executes no product operations. The daemon supplies authentication,
//! authorization, ceremony verification and domain execution. A JSON request is never
//! evidence of authorization. Secret values, recovery codes and private keys do not
//! enter these DTOs: privileged ingestion/reveal happens on the custodian/ceremony path.
//! Execution, including authorization and all domain decisions, belongs to the daemon.
#![forbid(unsafe_code)]

#[cfg(any(unix, windows))]
mod client;
mod sse;
#[cfg(any(unix, windows))]
pub use client::{LocalClient, LocalStream};
pub use sse::{SSE_END, SseDecoder, SseEvent, encode_sse_response};

/// Bind diagnostic operation numbers to this build's closed registry.
pub fn register_diagnostics() {
    rtk_crypto::log::catalogue(|i| OperationId::ALL.get(i).map(|id| id.as_str()));
}

/// Private local HTTP only. This header never enters a broker or federation request.
pub const LOCAL_STORY: &str = "x-rtk-local-story";
pub fn local_header(headers: &mut http::HeaderMap) {
    if let Some(id) = rtk_crypto::log::Context::current().local_story()
        && let Ok(value) = id.wire().parse()
    {
        headers.insert(LOCAL_STORY, value);
    }
}
pub fn operation_context(
    id: OperationId,
    context: rtk_crypto::log::Context,
) -> rtk_crypto::log::Context {
    let context = context.operation(id as usize);
    if matches!(id, OperationId::SecretUse | OperationId::Run) {
        context.sealed()
    } else {
        context
    }
}

mod documents;
pub mod dto;
mod error;
mod help;
mod numbers;
pub mod outcomes;
mod registry;
mod schema;
pub use documents::{McpAnnotations, McpTool, mcp_tools, openapi, openapi_of};
pub use error::{ApiError, ErrorKind};
pub use numbers::exact_numbers;
pub use registry::{
    Operation, OperationId, OperationSpec, Request, StreamOperation, operation, operation_for_tool,
    operations, ops,
};
