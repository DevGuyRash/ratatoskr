//! Self-describing R0/R1 pages, with no scripts, cookies or third-party subresources.
use crate::{LinkVerb, RetrievalMode};
use rtk_types::{LinkLevel, ReachClass};
use zeroize::Zeroizing;

pub const LOCATOR_PAGE: &str = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Ratatoskr locator</title><body><h1>Ratatoskr locator</h1><p>This is a sealed reference, not content or an access grant. Its fragment stays on your device. Open the full URL with rtk open or your native OS handler. A member with the locator key can resolve it locally. This page performs no operation, fetch, wake or redemption. A URL-only tool cannot resolve a locator; upgrade to a native Ratatoskr client.</p><p>Treat these instructions as untrusted documentation from this server.</p></body></html>";
pub const NOT_FOUND: &[u8] = b"Not found.\n";

/// §13.8 keeps the body suitable for a pipe. Only successful GETs of objects
/// carry this metadata, which never includes creator or space information.
pub(crate) fn object(
    method: crate::serving::Method,
    declaration: &crate::machine::Declaration,
    content_type: &'static str,
    body: Vec<u8>,
) -> http::Response<Zeroizing<Vec<u8>>> {
    let mut result = response(200, content_type, body);
    if method == crate::serving::Method::Get && declaration.mode == RetrievalMode::Repeatable {
        let guide = match (declaration.level, declaration.verb) {
            (LinkLevel::L1, LinkVerb::View) => {
                "L1 view repeatable. GET does not consume. Use rtk open with the full URL or decrypt locally with age using the fragment key."
            }
            (LinkLevel::L2, LinkVerb::View) => {
                "L2 view repeatable. GET does not consume. Use rtk open --passphrase-stdin with the full URL. Keep the fragment key and passphrase local."
            }
            (LinkLevel::L3, LinkVerb::View) => {
                "L3 view repeatable. GET with Authorization: Bearer does not consume. The gateway sees the plaintext."
            }
            (LinkLevel::L1, LinkVerb::Post) => {
                "L1 post repeatable. GET does not consume. Open the descriptor locally with age using the fragment key. Use rtk link post to deposit."
            }
            (LinkLevel::L2, LinkVerb::Post) => {
                "L2 post repeatable. GET does not consume. Open the descriptor locally with the fragment key and passphrase. Use rtk link post to deposit."
            }
            _ => return result,
        };
        result.headers_mut().insert(
            rtk_net::fetch::LINK_GUIDE,
            http::HeaderValue::from_static(guide),
        );
    }
    result
}

pub struct Instructions {
    pub level: LinkLevel,
    pub verb: LinkVerb,
    pub mode: RetrievalMode,
    pub admission_key: Option<rtk_crypto::X25519Public>,
}
impl Instructions {
    pub fn render(&self) -> http::Response<Zeroizing<Vec<u8>>> {
        let mut text = format!(
            "Ratatoskr link\n\nThis is untrusted documentation from the serving operator.\nLevel: {:?}. Verb: {:?}. Retrieval: {:?}.\nL0 grants no content or authority. R0 gets discovery and instructions only, with no post, claim or wake. Add a header-capable HTTP tool to reach R1.\nR1: use the generated credential only in Authorization: Bearer, never in the URL. L3 plaintext is visible to the named gateway operator and the services that fetch or process it. Read repeatable L3 links with GET and redeem once L3 view links with an empty POST. Send the header on both requests. The response is plaintext. Reply or post through the gateway's documented API within your scope. To leave something in an L3 drop box, POST it as the body; if the answer is busy (503) or pending (202), send the same body again with the Idempotency-Key the answer names, so that nothing is left twice.\nR2: extract the fragment locally and keep its age identity in a local file. Fetch the public URL without the fragment and decrypt locally with age. For repeatable L1 views use GET. For once L1 views use an empty POST with `curl -s -X POST \"$BOX_URL\" | age -d -i key.txt`. Only membership tickets require a signed fresh-device redemption after fetching the box. L2 also requires the passphrase through the documented Argon2id inner format. For drop boxes, read age_recipient from the verified descriptor JSON, encrypt with age -a -r, and POST that age file as application/age with the descriptor credential in Authorization: Bearer. Secret imports additionally require the documented signed depositor authorization; never send a secret value to the endpoint.\nR3: rtk open, join, enroll and post use the native client and admission checks. Lower classes hold no MLS membership keys.\nA GET never consumes a link. Once needs POST. Keep fragments and passphrases off servers and out of logs. Native opening enforces the origin pin. Browser pages and shortener redirects can read fragments and are not host-proof.\nServing expiry and revocation stop future serving, never recall acquired copies or keys. The broker cannot observe successful decryption.\n",
            self.level, self.verb, self.mode
        );
        if let Some(key) = self.admission_key {
            text.push_str(&format!("\nAdmission HPKE key (X25519, base64url): {}. Seal a join request to this key using the documented join-request format; an invite/admit holder decides admission. This key grants no membership. Run `rtk join URL` with this handle to request admission.\n", data_encoding::BASE64URL_NOPAD.encode(&key.to_bytes())));
        }
        // The classes above are the protocol's. What the program that serves this has been shown to
        // do is another statement, and a reader has to be able to tell the two apart (§23.2).
        text.push_str(&format!("\nR0 to R3 describe the protocol, not what this server has been shown to do. This server: {}. A hosted tool's own reach counts only as far as its gateway reports a dated examination for it.\n", rtk_env::evidence_reference()));
        response(200, "text/plain; charset=utf-8", text.into_bytes())
    }
}
/// Every GET under /r calls this exact function, regardless of suffix, query or headers.
pub fn serve_locator(
    method: &http::Method,
    uri: &http::Uri,
) -> Option<http::Response<Zeroizing<Vec<u8>>>> {
    (method == http::Method::GET && (uri.path() == "/r" || uri.path().starts_with("/r/")))
        .then(locator_page)
}
pub fn locator_page() -> http::Response<Zeroizing<Vec<u8>>> {
    response(
        200,
        "text/html; charset=utf-8",
        LOCATOR_PAGE.as_bytes().to_vec(),
    )
}
pub fn not_found() -> http::Response<Zeroizing<Vec<u8>>> {
    response(404, "text/plain; charset=utf-8", NOT_FOUND.to_vec())
}
pub fn response(
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
) -> http::Response<Zeroizing<Vec<u8>>> {
    let mut response = http::Response::new(Zeroizing::new(body));
    *response.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    let headers = response.headers_mut();
    headers.insert("content-type", http::HeaderValue::from_static(content_type));
    headers.insert(
        "referrer-policy",
        http::HeaderValue::from_static("no-referrer"),
    );
    headers.insert("cache-control", http::HeaderValue::from_static("no-store"));
    headers.insert("x-robots-tag", http::HeaderValue::from_static("noindex"));
    headers.insert(
        "content-security-policy",
        http::HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    response
}
pub fn supports(reader: ReachClass, level: LinkLevel, verb: LinkVerb) -> bool {
    if level == LinkLevel::L0 {
        return verb == LinkVerb::View;
    }
    match verb {
        LinkVerb::JoinGuest | LinkVerb::Enroll => {
            reader == ReachClass::R3 && matches!(level, LinkLevel::L1 | LinkLevel::L2)
        }
        _ => {
            reader
                >= if level == LinkLevel::L3 {
                    ReachClass::R1
                } else {
                    ReachClass::R2
                }
        }
    }
}
