//! Deterministic OpenAPI 3.1 and MCP views of the surface catalogue.
use crate::operations;
use schemars::generate::SchemaSettings;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// MCP tool metadata. Results use the identical response envelope as HTTP and CLI.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpTool {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub annotations: McpAnnotations,
}

/// Hints for display only; they grant no authority and never bypass daemon policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpAnnotations {
    pub read_only_hint: bool,
}

/// One tool per daemon operation, including typed refusal contracts for build gates.
/// Stream adapters deliver each response as structured output and forward cancellation.
pub fn mcp_tools() -> Vec<McpTool> {
    crate::registry::mcp_operations()
        .map(|spec| McpTool {
            name: spec.mcp_name(),
            description: spec.description.to_owned(),
            input_schema: spec.request_schema(),
            annotations: McpAnnotations {
                read_only_hint: spec.read_only(),
            },
        })
        .collect()
}

/// Generate a byte-stable document (serialize with serde_json). No clocks, filesystem,
/// network, deployment addresses or HashMap iteration participate in generation.
pub fn openapi() -> Value {
    openapi_of(operations())
}

/// The same document for a surface that carries only some of the operations, with the schemas
/// that these name and no others.
pub fn openapi_of<'a>(offered: impl IntoIterator<Item = &'a crate::OperationSpec>) -> Value {
    let mut generator = SchemaSettings::draft2020_12()
        .with(|settings| settings.definitions_path = "#/components/schemas/".into())
        .with_transform(crate::schema::bound_integers)
        .into_generator();
    let mut paths = Map::new();
    for spec in offered {
        let request = spec.request_in(&mut generator);
        let response = spec.response_in(&mut generator);
        let content = if spec.streaming {
            json!({"text/event-stream": {
                "schema": {"type":"string"},
                "x-rtk-event-schema": response,
                "x-rtk-event-types": {"response":"One JSON response envelope", "end":"Empty JSON object; clean stream completion"}
            }})
        } else {
            json!({"application/json": {"schema": response}})
        };
        let mut families = spec
            .outcomes()
            .iter()
            .map(crate::outcomes::family)
            .collect::<Vec<_>>();
        families.sort();
        families.dedup();
        paths.insert(spec.path(), json!({"post": {
            "operationId": spec.id.as_str(),
            "summary": spec.description,
            "x-rtk-json-capability": spec.schema_id(),
            "x-rtk-outcome-families": families,
            "x-rtk-build-refusal": spec.build_refusal(),
            "x-rtk-peer-credentials-required": true,
            "requestBody": {"required":true, "content":{"application/json":{"schema":request}}},
            "responses": {
                "200":{"description":"Typed result or domain outcome. Streams require an explicit end event.","content":content},
                "400":{"description":"Malformed HTTP framing or JSON arguments; operation not submitted. Decode-time bound-violated outcomes instead use a typed HTTP 200 reply."},
                "401":{"description":"Missing or invalid per-client authentication."},
                "403":{"description":"Peer or client not authorized."},
                "413":{"description":"JSON envelope exceeds 8 MiB; operation not submitted."}
            }
        }}));
    }
    paths.insert("/openapi.json".into(), json!({"get": {
        "operationId":"openapi", "summary":"Read the local API contract",
        "responses":{"200":{"description":"OpenAPI 3.1 document", "content":{"application/json":{"schema":{"type":"object"}}}}}
    }}));
    json!({
        "security":[{"perClientToken":[]}, {}],
        "openapi":"3.1.0",
        "jsonSchemaDialect":"https://json-schema.org/draft/2020-12/schema",
        "info":{"title":"Ratatoskr local API", "version":"1", "description":"HTTP/1.1 JSON over a Unix socket in a protected directory. Every request requires authorized OS peer credentials; multi-agent installations also require each client's own Authorization bearer token. No TCP listener is enabled by this contract. Domain outcomes use HTTP 200; a transport failure after submission leaves the outcome unknown."},
        "servers":[{"url":"http://localhost", "description":"Logical HTTP authority only; connect through the configured Unix socket."}],
        "paths": paths,
        "components":{"schemas":generator.take_definitions(true), "securitySchemes":{"perClientToken":{"type":"http","scheme":"bearer","description":"Additional per-client credential for multi-agent hosts, never a URL parameter."}}},
        "x-rtk-max-json-bytes": crate::dto::MAX_JSON_BYTES,
        "x-rtk-stream-protocol":"POST arguments with Accept: text/event-stream. event: response has one response envelope as data. event: end has {} as data. EOF without end is outcome-unknown. No automatic reconnection or mutation retry."
    })
}
