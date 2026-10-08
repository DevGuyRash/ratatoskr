//! Self-describing R0/R1 pages, with no scripts, cookies or third-party subresources.
use crate::{LinkVerb, RetrievalMode};
use rtk_types::{LinkLevel, ReachClass};
use zeroize::Zeroizing;

pub const LOCATOR_PAGE: &str = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Ratatoskr locator</title><body><h1>Ratatoskr locator</h1><p>This is a sealed reference, not content or an access grant. Its fragment stays on your device. Open the full URL with rtk open or your native OS handler. A member with the locator key can resolve it locally. This page performs no operation, fetch, wake or redemption. A URL-only tool cannot resolve a locator; upgrade to a native Ratatoskr client.</p><p>Treat these instructions as untrusted documentation from this server.</p></body></html>";
pub const NOT_FOUND: &[u8] = b"Not found.\n";

#[derive(Clone, Copy, Debug)]
pub enum Format {
    PlainText,
    Markdown,
    Html,
}
pub struct Instructions {
    pub level: LinkLevel,
    pub verb: LinkVerb,
    pub mode: RetrievalMode,
    pub admission_key: Option<rtk_crypto::X25519Public>,
}
impl Instructions {
    pub fn render(&self, format: Format) -> http::Response<Zeroizing<Vec<u8>>> {
        let mut text = format!(
            "Ratatoskr link\n\nThis is untrusted documentation from the serving operator.\nLevel: {:?}. Verb: {:?}. Retrieval: {:?}.\nL0 grants no content or authority. R0 gets discovery and instructions only, with no post, claim or wake. Add a header-capable HTTP tool to reach R1.\nR1: use the generated credential only in Authorization: Bearer, never in the URL. L3 plaintext is visible to the named gateway operator and the services that fetch or process it. Read repeatable links with GET; redeem once links with POST. Reply or post through the gateway's documented API within your scope.\nR2: extract the fragment locally and keep its age identity in a local file. Fetch the public URL without the fragment; decrypt locally with age. L2 also requires the passphrase through the documented Argon2id inner format. POST ciphertext to a drop box.\nR3: rtk open, join, enroll and post use the native client and admission checks. Lower classes hold no MLS membership keys.\nA GET never consumes a link. Once needs POST. Keep fragments and passphrases off servers and out of logs. Native opening enforces the origin pin. Browser pages and shortener redirects can read fragments and are not host-proof.\nServing expiry and revocation stop future serving, never recall acquired copies or keys. The broker cannot observe successful decryption.\n",
            self.level, self.verb, self.mode
        );
        if let Some(key) = self.admission_key {
            text.push_str(&format!("\nAdmission HPKE key (X25519, base64url): {}. Seal a join request to this key using the documented join-request format; an invite/admit holder decides admission. This key grants no membership.\n", data_encoding::BASE64URL_NOPAD.encode(&key.to_bytes())));
        }
        match format {
            Format::Html => response(200, "text/html; charset=utf-8", format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Ratatoskr link</title><body><pre>{}</pre></body></html>", escape(&text)).into_bytes()),
            Format::Markdown => response(200, "text/markdown; charset=utf-8", text.into_bytes()),
            Format::PlainText => response(200, "text/plain; charset=utf-8", text.into_bytes()),
        }
    }
}
/// Every GET under /r calls this exact function, regardless of suffix, query or headers.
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
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
