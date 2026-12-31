//! The HTTP contract of this gateway: what a client that has only an address and a credential can
//! call here (§17.4). The local API of a member's own daemon is another surface and offers more.
use rtk_sdk::services::{api, env};
use serde_json::{Value, json};

pub(crate) fn document(origin: &str) -> Value {
    let mut contract = api::openapi_of(crate::server::offered().map(|id| id.spec()));
    contract["info"] = json!({
        "title": "Ratatoskr gateway",
        "version": env!("CARGO_PKG_VERSION"),
        "x-evidence": env::evidence_reference(),
        "description": "HTTPS gateway. Encryption ends at its declared operator, who can read what it serves. Operations need a delegate credential made for this gateway, sent only in the Authorization header. A link needs the credential handed out with that link. Without one, GET / says how to get it.",
    });
    contract["servers"] = json!([{"url": origin}]);
    contract["security"] = json!([{"delegate": []}]);
    contract["components"]["securitySchemes"] = json!({
        "delegate": {"type": "http", "scheme": "bearer", "bearerFormat": "Biscuit",
            "description": "A bearer proves nothing about its sender: whoever holds a copy is that delegate. A delegate registered with a key signs each request as well (RFC 9421)."},
        "link": {"type": "http", "scheme": "bearer",
            "description": "The credential generated with one link. It opens that link and nothing else."},
    });
    if let Some(paths) = contract["paths"].as_object_mut() {
        for item in paths.values_mut() {
            if let Some(post) = item["post"].as_object_mut() {
                post.remove("x-rtk-peer-credentials-required");
            }
        }
        paths.insert("/l/{id}".into(), link());
    }
    contract
}

fn link() -> Value {
    let status = |description: &str| {
        json!({"description": description, "content": {"application/json": {"schema": {
        "type": "object", "required": ["status"], "properties": {
            "status": {"type": "string"},
            "redemption": {"type": "string"},
            "idempotency_key": {"type": "string"},
            "retry": {"type": "string"},
        }}}}})
    };
    let text = |description: &str| json!({"description": description, "content": {"text/plain": {"schema": {"type": "string"}}}});
    let nothing = "No such link, or no credential for it. The answer does not say which.";
    let once = "GET never uses a link up. For a link that opens once it answers with instructions, and an empty POST opens it.";
    json!({
        "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"},
            "description": "The last part of the link's address. A credential in the address is refused."}],
        "get": {
            "operationId": "link.open", "summary": "Read a link that can be read again, or how to use it.",
            "description": once, "security": [{"link": []}, {}],
            "responses": {"200": text("The content, or instructions."), "400": text(nothing), "404": text(nothing)},
        },
        "post": {
            "operationId": "link.redeem", "summary": "Open a link that opens once, or leave something in a drop box.",
            "description": "An empty body opens a link that opens once. For a drop box the body is what you leave there.",
            "security": [{"link": []}],
            "parameters": [{"name": "Idempotency-Key", "in": "header", "required": false,
                "schema": {"type": "string", "minLength": 1, "maxLength": 256},
                "description": "Drop boxes only. The same key, body and credential are one deposit, however often they are sent."}],
            "requestBody": {"required": false, "content": {"application/octet-stream": {
                "schema": {"type": "string", "format": "binary", "maxLength": crate::l3::MAX_CONTENT}}}},
            "responses": {
                "200": {"description": "The content, or for a drop box that it was taken.", "content": {
                    "text/plain": {"schema": {"type": "string"}}, "application/json": {"schema": {"type": "object"}}}},
                "202": status("Not known yet whether it was left. Send the same body again with the idempotency_key given here."),
                "400": status("An empty deposit or an Idempotency-Key that is not usable, or no such link."),
                "404": text(nothing),
                "408": status("The body did not arrive in time. Nothing was left."),
                "413": status("Too large. Nothing was left."),
                "503": status("Busy. Nothing was left. Try again after the time in Retry-After."),
            },
        },
    })
}
