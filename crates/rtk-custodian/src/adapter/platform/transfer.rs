use super::*;
use rtk_net::{HttpRequest, Limits, SendProgress};
use serde_json::{Value, json};

pub(super) fn segment(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}
/// The repository of a GitHub account, without the App that may act there.
pub(super) fn repo(s: &str) -> Result<String> {
    let fields: Vec<_> = github::account(s)?.0.split('/').collect();
    if fields.len() != 2
        || fields.iter().any(|s| {
            s.is_empty()
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    {
        return Err(outside());
    }
    Ok(format!("{}/{}", fields[0], fields[1]))
}
/// Access tokens minted for a platform whose credential only asks for them (a Teams client secret,
/// a GitHub App's key), by the digest of the exchange that minted them. They live in custodian
/// memory only, are never returned, and are dropped before they expire, when the platform refuses
/// one, and when a platform credential is retired.
type CachedToken = std::sync::Arc<tokio::sync::Mutex<Option<(Zeroizing<String>, Timestamp)>>>;
pub(super) type Tokens = BTreeMap<[u8; 32], CachedToken>;

/// The app ID and connector service path of a Teams account (`<app id>/teams`).
fn teams_account(account: &str) -> Result<(&str, &str)> {
    let (app, path) = account
        .split_once('/')
        .map_or((account, ""), |(app, _)| (app, &account[app.len()..]));
    let path = path.trim_end_matches('/');
    if app.is_empty()
        || !app.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || path.split('/').any(|segment| matches!(segment, "." | ".."))
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
    {
        return Err(outside());
    }
    Ok((app, path))
}

/// Whether a GitHub refusal is a rate limit: GitHub answers both its primary and its secondary
/// limits with 403 or 429, told apart from a permission refusal by these headers.
pub(super) fn github_rate_limited(status: u16, headers: &http::HeaderMap) -> bool {
    status == 403
        && (headers.contains_key(http::header::RETRY_AFTER)
            || headers
                .get("x-ratelimit-remaining")
                .is_some_and(|remaining| remaining == "0"))
}

/// E1 permits only provider file reads. The caller cannot choose an API method by URL.
fn download_path(platform: &str, account: &str, url: &url::Url, media: bool) -> Result<()> {
    let path = url.path();
    // Reject ambiguous routing/decoding and API query methods, including encoded separators.
    if url.fragment().is_some()
        || path.contains('%')
        || path.contains('\\')
        || path.split('/').any(|s| matches!(s, "." | ".."))
        || (url.query().is_some() && platform != "discord")
    {
        return Err(outside());
    }
    let under = |prefix: &str| {
        path.strip_prefix(prefix)
            .is_some_and(|tail| !tail.is_empty())
    };
    let allowed = match platform {
        "slack" => ["/files-pri/", "/files-tmb/", "/files/"]
            .iter()
            .any(|p| under(p)),
        "github" => {
            under(&format!("/repos/{}/contents/", repo(account)?))
                || under("/user-attachments/assets/")
                || under("/user-attachments/files/")
                || under("/files/")
                || (url.host_str() == Some("raw.githubusercontent.com")
                    && under(&format!("/{}/", repo(account)?)))
        }
        "discord" => {
            under("/attachments/")
                && url
                    .query_pairs()
                    .all(|(k, _)| matches!(k.as_ref(), "ex" | "is" | "hm"))
        }
        "teams" => {
            under(&format!("{}/v3/attachments/", teams_account(account)?.1))
                && path.contains("/views/")
        }
        "matrix" => [
            "/_matrix/client/v1/media/download/",
            "/_matrix/media/v3/download/",
            "/_matrix/media/r0/download/",
        ]
        .iter()
        .any(|p| under(p)),
        // Received MMS files are served from the creator-pinned media origin, which holds
        // nothing else; the API origin serves the files this account uploaded.
        "sms" if media => under("/"),
        "sms" => path
            .strip_prefix("/v2/media/")
            .is_some_and(|id| !id.is_empty() && !id.contains('/')),
        "twilio" => {
            let prefix = format!("/2010-04-01/Accounts/{}/Messages/", segment(account));
            path.strip_prefix(&prefix).is_some_and(|tail| {
                let fields: Vec<_> = tail.split('/').collect();
                fields.len() == 3
                    && !fields[0].is_empty()
                    && fields[1] == "Media"
                    && !fields[2].is_empty()
            })
        }
        // Telegram uses the dedicated getFile + /file/bot… grammar only.
        _ => false,
    };
    if allowed { Ok(()) } else { Err(outside()) }
}
pub(super) fn json_bytes(v: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| outside())
}
pub(super) fn object(status: u16, body: &[u8]) -> Result<Value> {
    if !(200..300).contains(&status) {
        return Err(fixed_error());
    }
    serde_json::from_slice(body).map_err(|_| fixed_error())
}
/// Escape control tokens before applying Slack's truncation threshold. Upload
/// links are already URLs and must not be escaped a second time.
pub fn slack_text<'a>(text: &str, links: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut rendered = text
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    for link in links {
        rendered.push('\n');
        rendered.push_str(link);
    }
    (rendered.chars().count() <= 40_000).then_some(rendered)
}

fn slack_response(body: &[u8]) -> Result<()> {
    let json: Value =
        serde_json::from_slice(body).map_err(|_| Error::unknown("unreadable Slack response"))?;
    if json.get("ok") == Some(&Value::Bool(true)) {
        return Ok(());
    }
    if json.get("ok") != Some(&Value::Bool(false)) {
        return Err(Error::unknown("unclassified Slack response"));
    }
    if matches!(
        json.get("error").and_then(Value::as_str),
        Some("ratelimited" | "fatal_error" | "internal_error" | "service_unavailable")
    ) {
        return Err(Error::unknown("transient Slack response"));
    }
    Err(fixed_error())
}
pub(super) fn field(v: &Value, name: &str) -> Result<String> {
    v.pointer(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 4096)
        .map(str::to_owned)
        .ok_or_else(fixed_error)
}
/// A form of text `fields`, then `files`, each under `name`, whose `[]` takes the file's number.
pub(super) fn multipart(
    fields: &[(&str, &str)],
    files: &[File],
    name: &str,
) -> Result<(String, Vec<u8>)> {
    // Delimiter is selected from the file hashes and rejected if present in any part.
    let mut seed = Vec::new();
    for f in files {
        seed.extend(rtk_crypto::sha256(&f.bytes));
    }
    let boundary = format!(
        "rtk-{}",
        data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&seed))
    );
    let within = |part: &[u8]| {
        part.windows(boundary.len())
            .any(|bytes| bytes == boundary.as_bytes())
    };
    let mut body = Vec::new();
    for (name, value) in fields {
        if within(value.as_bytes()) {
            return Err(outside());
        }
        let kind = if *name == "payload_json" {
            "Content-Type: application/json\r\n"
        } else {
            ""
        };
        body.extend(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n{kind}\r\n{value}\r\n").as_bytes());
    }
    for (index, file) in files.iter().enumerate() {
        if within(&file.bytes) || file.media_type.contains(['"', '\\']) {
            return Err(outside());
        }
        // A quote would end the name early; the name is only what the reader sees.
        let shown = file.name.replace(['"', '\\'], "_");
        let name = name.replace("[]", &format!("[{index}]"));
        body.extend(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{shown}\"\r\nContent-Type: {}\r\n\r\n",file.media_type).as_bytes());
        body.extend(&file.bytes);
        body.extend(b"\r\n");
    }
    body.extend(format!("--{boundary}--\r\n").as_bytes());
    Ok((format!("multipart/form-data; boundary={boundary}"), body))
}
impl Custodian {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn platform_http(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        method: &str,
        path: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let Destination::Origin {
            origin,
            identity_pin,
        } = dest
        else {
            return Err(outside());
        };
        let url = Zeroizing::new(if plan.platform == "telegram" {
            let token = std::str::from_utf8(value.expose()).map_err(|_| outside())?;
            if token
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric() && !b"_:-".contains(&b))
            {
                return Err(outside());
            }
            if let Some(file) = path.strip_prefix("/file/") {
                format!("{}/file/bot{token}/{file}", origin.trim_end_matches('/'))
            } else {
                format!("{}/bot{token}{path}", origin.trim_end_matches('/'))
            }
        } else if plan.platform == "teams" && !matches!(plan.request, Request::Download { .. }) {
            format!(
                "{}{}{path}",
                origin.trim_end_matches('/'),
                teams_account(&plan.account)?.1
            )
        } else {
            format!("{}{path}", origin.trim_end_matches('/'))
        });
        let destination = rtk_net::Destination::parse(&url)?;
        if destination.protocol() != rtk_net::Protocol::Https
            || destination.origin() != rtk_net::Destination::parse(origin)?.origin()
        {
            return Err(outside());
        }
        let mut request = HttpRequest::new(
            http::Method::from_bytes(method.as_bytes()).map_err(|_| outside())?,
            destination,
            Zeroizing::new(body),
        );
        request.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_str(content_type).map_err(|_| outside())?,
        );
        // A received MMS file's link is public: the API key goes only to the API origin.
        let public_media = plan.platform == "sms"
            && matches!(plan.request, Request::Download { .. })
            && rtk_net::Destination::parse(&plan.gateway)
                .is_ok_and(|media| media.origin() == request.destination.origin());
        let auth = if plan.platform == "twilio" || twilio_voice(plan) {
            let account = if twilio_voice(plan) {
                voice_account(plan)?.0
            } else {
                plan.account.as_str()
            };
            let mut login = Zeroizing::new(account.as_bytes().to_vec());
            login.push(b':');
            login.extend(value.expose());
            Zeroizing::new(format!("Basic {}", data_encoding::BASE64.encode(&login)))
        } else if plan.platform == "teams" {
            // Every call of every platform would hold this exchange in full.
            let exchange = self.teams_token(plan, value, received);
            let token = Box::pin(self.minted(plan, dest, value, exchange)).await?;
            Zeroizing::new(format!("Bearer {}", *token))
        } else {
            let token = std::str::from_utf8(value.expose()).map_err(|_| outside())?;
            Zeroizing::new(format!(
                "{} {token}",
                if plan.platform == "discord" {
                    "Bot"
                } else {
                    "Bearer"
                }
            ))
        };
        let mut header = http::HeaderValue::from_str(&auth).map_err(|_| outside())?;
        header.set_sensitive(true);
        if plan.platform != "telegram"
            && !(plan.platform == "discord" && matches!(plan.request, Request::Download { .. }))
            && !public_media
        {
            request.headers.insert(http::header::AUTHORIZATION, header);
        }
        if plan.platform == "github" && matches!(plan.request, Request::Download { .. }) {
            request.headers.insert(
                http::header::ACCEPT,
                http::HeaderValue::from_static("application/vnd.github.raw+json"),
            );
        }
        let network = self
            .network(Some(*identity_pin))
            .ok_or(Error::from(Outcome::CapabilityAbsent))?;
        let limits = Limits {
            request_bytes: MAX_DOCUMENT,
            // A sync also carries what other servers put into their invitations.
            response_bytes: if plan.platform == "matrix"
                && path.starts_with("/_matrix/client/v3/sync?")
            {
                super::matrix::MAX_SYNC
            } else {
                MAX_DOCUMENT
            },
            ..Default::default()
        };
        // Reading changes nothing at the platform.
        let earlier = (request.method != http::Method::GET).then(|| received.sending());
        let unchanged = || {
            if let Some(earlier) = earlier {
                received.untaken(earlier);
            }
        };
        let response = network
            .send(request, limits, SendProgress::default())
            .await
            .map_err(|e| {
                if e.is_pre_send() {
                    unchanged();
                }
                if (plan.platform == "matrix" && method == "GET"
                    || matches!(
                        plan.request,
                        Request::Download { .. }
                            | Request::TelegramFile { .. }
                            | Request::Poll { .. }
                            | Request::Messages { .. }
                    ))
                    && e.kind == rtk_net::ErrorKind::ResponseTooLarge
                {
                    Error::from(Outcome::Overloaded)
                } else if e.is_pre_send() {
                    Error::new(rtk_types::HasOutcome::outcome(&e), crate::net::NOT_SENT)
                } else {
                    Error::unknown("platform request may have arrived")
                }
            })?;
        // Kept as it arrived, before any reading of it decides anything (§7.11 Tier L).
        received.keep_reply(&response.headers, &response.body);
        let status = response.status.as_u16();
        if rtk_delivery::definite_refusal(status) {
            if let Some(earlier) = earlier {
                received.refusal(earlier);
            }
        } else if plan.platform == "slack"
            && (200..300).contains(&status)
            && slack_response(&response.body).is_err_and(|e| e.outcome == Outcome::Failed)
        {
            unchanged();
        }
        if crate::net::coded(&response.headers, &response.body) {
            return Err(Error::failed(crate::net::CODED));
        }
        if plan.platform == "github" && github_rate_limited(status, &response.headers) {
            return Ok((429, response.body));
        }
        let minted = plan.platform == "teams"
            || plan.platform == "github" && github::account(&plan.account)?.1.is_some();
        if minted && status == 401 {
            // The platform no longer accepts this access token, and took nothing under it: the
            // next attempt mints another.
            self.inner.platform_sessions.1.lock().await.clear();
            return Err(Error::new(Outcome::TargetUnavailable, crate::net::NOT_SENT));
        }
        if plan.platform == "slack"
            && matches!(&plan.request, Request::Post { .. } | Request::Upload { .. })
            && (path == "/api/chat.postMessage"
                || path == "/api/files.getUploadURLExternal"
                || path == "/api/files.completeUploadExternal")
            && (200..300).contains(&status)
        {
            slack_response(&response.body)?;
        }
        Ok((status, response.body))
    }
    /// The access token that `exchange` yields for this credential toward `dest`, with how long it
    /// may be used. It is reused for that long.
    pub(super) async fn minted(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        exchange: impl Future<Output = Result<(Zeroizing<String>, rtk_types::DurationMs)>>,
    ) -> Result<Zeroizing<String>> {
        let mut identity = Zeroizing::new(rtk_codec::to_vec(&(
            dest,
            &plan.platform,
            &plan.account,
            &plan.gateway,
            plan.gateway_pin,
        ))?);
        identity.extend_from_slice(value.expose());
        let key = rtk_crypto::sha256(&identity);
        // Only wait for the same credential. Retirement can detach the
        // whole cache while a mint is in flight, without repopulating it.
        let slot = {
            let mut tokens = self.inner.platform_sessions.1.lock().await;
            let now = self.now();
            tokens.retain(|_, slot| {
                std::sync::Arc::strong_count(slot) > 1
                    || slot
                        .try_lock()
                        .is_ok_and(|entry| entry.as_ref().is_some_and(|(_, until)| now < *until))
            });
            tokens.entry(key).or_default().clone()
        };
        let mut cached = slot.lock().await;
        let now = self.now();
        if let Some((token, until)) = cached.as_ref()
            && now < *until
        {
            return Ok(token.clone());
        }
        let (token, lifetime) = exchange.await?;
        *cached = Some((token.clone(), now.saturating_add(lifetime)));
        Ok(token)
    }
    /// The bot's connector access token: the client secret exchanged at the creator-pinned
    /// token endpoint (OAuth 2.0 client credentials), usable until shortly before it expires.
    async fn teams_token(
        &self,
        plan: &PlatformPlan,
        value: &SecretValue,
        received: &crate::usepath::Received,
    ) -> Result<(Zeroizing<String>, rtk_types::DurationMs)> {
        let (app, _) = teams_account(&plan.account)?;
        let secret = std::str::from_utf8(value.expose()).map_err(|_| outside())?;
        // Percent-encoding can triple each byte; reserving it all keeps the secret in this one
        // zeroizing buffer.
        let mut form = Zeroizing::new(String::with_capacity(256 + app.len() + secret.len() * 3));
        form.push_str("grant_type=client_credentials&scope=https%3A%2F%2Fapi.botframework.com%2F.default&client_id=");
        form.push_str(app);
        form.push_str("&client_secret=");
        form.extend(url::form_urlencoded::byte_serialize(secret.as_bytes()));
        let endpoint = rtk_net::Destination::parse(&plan.gateway)?;
        if endpoint.protocol() != rtk_net::Protocol::Https {
            return Err(outside());
        }
        let network = self
            .network(Some(plan.gateway_pin))
            .ok_or(Error::from(Outcome::CapabilityAbsent))?;
        let mut request = HttpRequest::new(
            http::Method::POST,
            endpoint,
            Zeroizing::new(form.as_bytes().to_vec()),
        );
        request.headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        // Whatever goes wrong here, nothing has been sent to the connector.
        let unsent = |outcome: Outcome| Error::new(outcome, crate::net::NOT_SENT);
        let response = network
            .send(request, Limits::default(), SendProgress::default())
            .await
            .map_err(|e| unsent(rtk_types::HasOutcome::outcome(&e)))?;
        received.keep_reply(&response.headers, &response.body);
        if !response.status.is_success() {
            return Err(
                if response.status.is_client_error()
                    && response.status != http::StatusCode::TOO_MANY_REQUESTS
                {
                    Error::denied("the token endpoint refused the client secret")
                } else {
                    unsent(Outcome::TargetUnavailable)
                },
            );
        }
        #[derive(Deserialize)]
        struct Granted {
            access_token: String,
            expires_in: u64,
            token_type: String,
        }
        let granted: Granted = serde_json::from_slice(&response.body)
            .map_err(|_| unsent(Outcome::TargetUnavailable))?;
        let token = Zeroizing::new(granted.access_token);
        if !granted.token_type.eq_ignore_ascii_case("bearer")
            || token.is_empty()
            || token.len() > 16 * 1024
        {
            return Err(unsent(Outcome::TargetUnavailable));
        }
        let lifetime =
            rtk_types::DurationMs::from_secs(granted.expires_in.min(86_400).saturating_sub(300));
        Ok((token, lifetime))
    }
    pub(super) async fn platform_transfer(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        // `@workspace/user` addresses one user: Discord and Teams post only to a conversation, so
        // the conversation with that user is opened first. Opening it is idempotent on both.
        if let Request::Post { target, .. }
        | Request::Upload { target, .. }
        | Request::Delete { target, .. } = &plan.request
            && matches!(plan.platform.as_str(), "discord" | "teams")
            && let Some(address) = target.strip_prefix('@')
        {
            let (workspace, user) = address.split_once('/').ok_or_else(outside)?;
            let (path, body) = if plan.platform == "discord" {
                ("/api/v10/users/@me/channels", json!({"recipient_id": user}))
            } else {
                (
                    "/v3/conversations",
                    json!({
                        "bot": {"id": format!("28:{}", teams_account(&plan.account)?.0)},
                        "members": [{"id": user}],
                        "tenantId": workspace,
                        "channelData": {"tenant": {"id": workspace}},
                        "isGroup": false,
                    }),
                )
            };
            let (status, reply) = self
                .platform_http(
                    plan,
                    dest,
                    value,
                    received,
                    "POST",
                    path,
                    "application/json",
                    json_bytes(&body)?,
                )
                .await?;
            if !(200..300).contains(&status) {
                return Ok((status, reply));
            }
            // An opened conversation says nothing yet.
            received.untaken(false);
            let conversation = field(&object(status, &reply)?, "/id")?;
            return Box::pin(self.platform_transfer(
                &addressed(plan, conversation)?,
                dest,
                value,
                received,
            ))
            .await;
        }
        // A Matrix user ID begins with `@`; every other address there is a room.
        if let Request::Post { target, .. } | Request::Upload { target, .. } = &plan.request
            && plan.platform == "matrix"
            && target.starts_with('@')
        {
            let room = match self
                .matrix_room(plan, dest, value, received, target)
                .await?
            {
                Ok(room) => room,
                Err(refused) => return Ok(refused),
            };
            return Box::pin(self.platform_transfer(
                &addressed(plan, room)?,
                dest,
                value,
                received,
            ))
            .await;
        }
        match &plan.request {
            Request::Phone(command) if twilio_voice(plan) => {
                let (path, body) = twilio_call(plan, command)?;
                if matches!(command, PhoneCommand::Reject { .. }) {
                    // The provider signs no timestamp. A replay cannot ring the
                    // person back after the incoming leg has ended.
                    let (code, body) = self
                        .platform_http(
                            plan,
                            dest,
                            value,
                            received,
                            "GET",
                            &path,
                            "application/json",
                            vec![],
                        )
                        .await?;
                    let call = object(code, &body)?;
                    if call["direction"] != "inbound"
                        || !matches!(call["status"].as_str(), Some("in-progress" | "ringing"))
                    {
                        return Err(outside());
                    }
                }
                self.platform_http(
                    plan,
                    dest,
                    value,
                    received,
                    "POST",
                    &path,
                    "application/x-www-form-urlencoded",
                    body,
                )
                .await
            }
            Request::Phone(command) => {
                let (path, body) = phone(plan, command)?;
                self.platform_http(
                    plan,
                    dest,
                    value,
                    received,
                    "POST",
                    &path,
                    "application/json",
                    json_bytes(&body)?,
                )
                .await
            }
            Request::PostMedia { target, text, urls } => {
                if plan.platform == "sms" {
                    self.platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "POST",
                        "/v2/messages",
                        "application/json",
                        json_bytes(
                            &json!({"from":plan.account,"to":target,"text":text,"media_urls":urls}),
                        )?,
                    )
                    .await
                } else {
                    let body = {
                        let mut form = url::form_urlencoded::Serializer::new(String::new());
                        form.append_pair("To", target)
                            .append_pair("From", &plan.gateway)
                            .append_pair("Body", text);
                        for url in urls {
                            form.append_pair("MediaUrl", url);
                        }
                        form.finish().into_bytes()
                    };
                    self.platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "POST",
                        &format!(
                            "/2010-04-01/Accounts/{}/Messages.json",
                            segment(&plan.account)
                        ),
                        "application/x-www-form-urlencoded",
                        body,
                    )
                    .await
                }
            }
            Request::TelegramFile { file_id } => {
                let (status, bytes) = self
                    .platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "GET",
                        &format!("/getFile?file_id={}", segment(file_id)),
                        "application/json",
                        vec![],
                    )
                    .await?;
                let response = object(status, &bytes)?;
                if response.get("ok") != Some(&Value::Bool(true)) {
                    return Err(fixed_error());
                }
                let path = field(&response, "/result/file_path")?;
                if path
                    .split('/')
                    .any(|p| p.is_empty() || matches!(p, "." | ".."))
                    || path.contains(['?', '#', '\\'])
                {
                    return Err(outside());
                }
                self.platform_http(
                    plan,
                    dest,
                    value,
                    received,
                    "GET",
                    &format!("/file/{path}"),
                    "application/octet-stream",
                    vec![],
                )
                .await
            }
            Request::Poll { cursor } if plan.platform == "matrix" => {
                self.matrix_sync(plan, dest, value, received, cursor.as_deref())
                    .await
            }
            Request::Poll { cursor } => {
                self.telegram_updates(plan, dest, value, received, cursor.as_deref())
                    .await
            }
            Request::Messages {
                room,
                from,
                to,
                invited,
            } => {
                self.matrix_messages(plan, dest, value, received, room, from, to, *invited)
                    .await
            }
            Request::Delete { target, post } => {
                let (target, post) = if plan.platform == "matrix" {
                    let (room, events) = post.split_once(' ').ok_or_else(outside)?;
                    if room.is_empty()
                        || events.is_empty()
                        || (!target.starts_with('@') && room != target)
                    {
                        return Err(outside());
                    }
                    (room, events)
                } else {
                    (target.as_str(), post.as_str())
                };
                self.delete_parts(plan, dest, value, received, target, post)
                    .await
            }
            Request::TwilioMessage { sid } => {
                self.platform_http(
                    plan,
                    dest,
                    value,
                    received,
                    "GET",
                    &format!(
                        "/2010-04-01/Accounts/{}/Messages/{}.json",
                        segment(&plan.account),
                        segment(sid)
                    ),
                    "application/json",
                    vec![],
                )
                .await
            }
            // https://docs.github.com/en/rest/repos/repos#get-a-repository (read 30 Dec 2026). A
            // token needs the permission "metadata" for it; one without it is refused, and then
            // nothing is posted.
            Request::Repository => {
                let path = format!("/repos/{}", repo(&plan.account)?);
                let (status, body) = self
                    .platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "GET",
                        &path,
                        "application/json",
                        vec![],
                    )
                    .await?;
                let private = object(status, &body)?
                    .get("private")
                    .and_then(Value::as_bool)
                    .ok_or_else(fixed_error)?;
                Ok((
                    status,
                    Zeroizing::new(json_bytes(&json!({"private": private}))?),
                ))
            }
            Request::Channel { channel } => {
                let (status, body) = self
                    .platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "GET",
                        &format!("/api/v10/channels/{}", segment(channel)),
                        "application/json",
                        vec![],
                    )
                    .await?;
                if status != 200 {
                    return Ok((status, Zeroizing::new(json_bytes(&json!({}))?)));
                }
                let whole = object(status, &body)?;
                let told: serde_json::Map<_, _> = ["name", "type", "parent_id"]
                    .into_iter()
                    .filter_map(|name| Some((name.to_owned(), whole.get(name)?.clone())))
                    .collect();
                Ok((status, Zeroizing::new(json_bytes(&told.into())?)))
            }
            Request::Download { url } => {
                let Destination::Origin { origin, .. } = dest else {
                    return Err(outside());
                };
                let destination = rtk_net::Destination::parse(url)?;
                let parsed = url::Url::parse(url).map_err(|_| outside())?;
                let own = destination.origin() == rtk_net::Destination::parse(origin)?.origin();
                download_path(&plan.platform, &plan.account, &parsed, !own)?;
                let download_dest = if own {
                    dest.clone()
                } else if matches!(
                    plan.platform.as_str(),
                    "slack" | "github" | "discord" | "sms"
                ) && destination.origin()
                    == rtk_net::Destination::parse(&plan.gateway)?.origin()
                    && rtk_net::Destination::parse(&plan.gateway)?.protocol()
                        == rtk_net::Protocol::Https
                {
                    Destination::Origin {
                        origin: destination.origin().as_str().into(),
                        identity_pin: plan.gateway_pin,
                    }
                } else {
                    return Err(outside());
                };
                let path = destination
                    .url()
                    .strip_prefix(destination.origin().as_str())
                    .ok_or_else(outside)?;
                self.platform_http(
                    plan,
                    &download_dest,
                    value,
                    received,
                    "GET",
                    path,
                    "application/octet-stream",
                    vec![],
                )
                .await
            }
            Request::Upload { target, file } => {
                let uploaded = self
                    .upload_file(plan, dest, value, received, target, None, file)
                    .await?;
                Ok((200, Zeroizing::new(json_bytes(&uploaded)?)))
            }
            Request::Post {
                target,
                text,
                files,
                thread,
            } => {
                if thread.is_some() && plan.platform != "slack" {
                    return Err(outside());
                }
                let thread = thread.as_deref();
                if plan.platform == "matrix" {
                    return self
                        .matrix_post(plan, dest, value, received, target, text, files)
                        .await;
                }
                if plan.platform == "telegram" {
                    return self
                        .telegram_post(plan, dest, value, received, target, text, files)
                        .await;
                }
                if plan.platform == "discord" && !files.is_empty() {
                    let attachments: Vec<_> = files
                        .iter()
                        .enumerate()
                        .map(|(i, f)| json!({"id":i,"filename":f.name}))
                        .collect();
                    let payload = json!({"content":text,"attachments":attachments,"allowed_mentions":{"parse":[]}});
                    let (content_type, body) = multipart(
                        &[("payload_json", payload.to_string().as_str())],
                        files,
                        "files[]",
                    )?;
                    return self
                        .platform_http(
                            plan,
                            dest,
                            value,
                            received,
                            "POST",
                            &format!("/api/v10/channels/{}/messages", segment(target)),
                            &content_type,
                            body,
                        )
                        .await;
                }
                let mut uploads = Vec::new();
                for file in files {
                    // Any failed later step follows a potentially visible upload. E3 owns the
                    // ambiguity; this adapter never retries a partial multi-call publication.
                    uploads.push(
                        self.upload_file(plan, dest, value, received, target, thread, file)
                            .await
                            .map_err(|_| Error::unknown("platform transfer incomplete"))?,
                    );
                }
                let mut text = text.clone();
                let (path, body, content_type) = match plan.platform.as_str() {
                    "slack" => {
                        let links = uploads
                            .iter()
                            .filter_map(|file| file.get("url").and_then(Value::as_str));
                        text = slack_text(&text, links).ok_or_else(|| {
                            if uploads.is_empty() {
                                outside()
                            } else {
                                Error::unknown(
                                    "Slack text with uploaded links exceeds the message limit",
                                )
                            }
                        })?;
                        let mut post = json!({"channel":target,"text":text,"unfurl_links":false,"unfurl_media":false,"parse":"none","link_names":false,"mrkdwn":false});
                        if let Some(thread) = thread {
                            post["thread_ts"] = thread.into();
                        }
                        (
                            "/api/chat.postMessage".into(),
                            json_bytes(&post)?,
                            "application/json",
                        )
                    }
                    "github" => {
                        text = text.replace('@', "@\u{200b}");
                        for uploaded in &uploads {
                            text.push_str(&format!("\n{}", field(uploaded, "/url")?));
                        }
                        // Invisible in the rendered comment. A comment posted as an ordinary
                        // account carries no bot marker, and one whose answer was lost has no
                        // known ID, so this is what keeps it from coming back inbound (§11.5).
                        text.push_str("\n\n");
                        text.push_str(GITHUB_MARK);
                        (
                            format!(
                                "/repos/{}/issues/{}/comments",
                                repo(&plan.account)?,
                                segment(target)
                            ),
                            json_bytes(&json!({"body":text}))?,
                            "application/json",
                        )
                    }
                    "discord" => (
                        format!("/api/v10/channels/{}/messages", segment(target)),
                        json_bytes(&json!({"content":text,"allowed_mentions":{"parse":[]}}))?,
                        "application/json",
                    ),
                    "teams" => (
                        format!("/v3/conversations/{}/activities", segment(target)),
                        json_bytes(&json!({"type":"message","text":text,"attachments":uploads}))?,
                        "application/json",
                    ),
                    "voice" => voice_notice(plan, target, &text)?,
                    "sms" => {
                        let urls = uploads
                            .iter()
                            .map(|u| field(u, "/url"))
                            .collect::<Result<Vec<_>>>()?;
                        (
                            "/v2/messages".into(),
                            json_bytes(
                                &json!({"from":plan.account,"to":target,"text":text,"media_urls":urls}),
                            )?,
                            "application/json",
                        )
                    }
                    "twilio" => {
                        let mut form = url::form_urlencoded::Serializer::new(String::new());
                        form.append_pair("To", target).append_pair("Body", &text);
                        // The creator-fixed gateway is the sending telephone number in this profile.
                        form.append_pair("From", &plan.gateway);
                        for u in &uploads {
                            form.append_pair("MediaUrl", &field(u, "/url")?);
                        }
                        (
                            format!(
                                "/2010-04-01/Accounts/{}/Messages.json",
                                segment(&plan.account)
                            ),
                            form.finish().into_bytes(),
                            "application/x-www-form-urlencoded",
                        )
                    }
                    _ => return Err(outside()),
                };
                let result = self
                    .platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "POST",
                        &path,
                        content_type,
                        body,
                    )
                    .await;
                if uploads.is_empty() {
                    return result;
                }
                let ambiguous = || Error::unknown("publication after upload ambiguous");
                let (status, reply) = result.map_err(|_| ambiguous())?;
                if !(200..300).contains(&status) {
                    return Ok((status, reply));
                }
                // On these a burn has to take back each file by a request of its own.
                let parts = match plan.platform.as_str() {
                    "slack" => file_parts(&reply, "/ts", &uploads, |file| field(file, "/id")),
                    "github" => file_parts(&reply, "/id", &uploads, |file| {
                        Ok(format!("{}@{}", field(file, "/path")?, field(file, "/id")?))
                    }),
                    _ => return Ok((status, reply)),
                };
                let named = parts.and_then(|parts| whole(&reply, &parts));
                Ok((status, named.map_err(|_| ambiguous())?))
            }
            _ => Err(outside()),
        }
    }
    /// Take back every part of a post, whatever becomes of the others. A part that is already gone
    /// is done. If one may still go, the whole deletion is unfinished and is asked for again; only
    /// then does a refusal count.
    #[allow(clippy::too_many_arguments)]
    async fn delete_parts(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        target: &str,
        post: &str,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let earlier = received.taken();
        let (mut unfinished, mut refused) = (None, None);
        for (index, part) in post.split(' ').enumerate() {
            let answer = self
                .delete_part(plan, dest, value, received, target, part, index)
                .await;
            match &answer {
                Ok((200..=299 | 404 | 410, _)) => {}
                Ok((429 | 500..=599, _)) => unfinished = Some(answer),
                // Somebody changed the repository meanwhile.
                Ok((409, _)) => {
                    unfinished = Some(Err(Error::unknown("the repository changed meanwhile")));
                }
                Ok(_) => refused = Some(answer),
                Err(error) if error.outcome == Outcome::Failed => refused = Some(answer),
                Err(_) if index > 0 => {
                    unfinished = Some(Err(Error::unknown("part of a post may still be there")));
                }
                Err(_) => unfinished = Some(answer),
            }
        }
        if unfinished.is_none() && refused.is_some() {
            // The part that stays was refused. That others are gone does not put this in doubt.
            received.untaken(earlier);
        }
        unfinished
            .or(refused)
            .unwrap_or_else(|| Ok((200, Zeroizing::new(b"{\"ok\":true}".to_vec()))))
    }
    /// Take back the message or file `post` names, the part at `index` of a whole post.
    #[allow(clippy::too_many_arguments)]
    async fn delete_part(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        target: &str,
        post: &str,
        index: usize,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        match plan.platform.as_str() {
            "matrix" => {
                return self
                    .matrix_redact(plan, dest, value, received, target, post, index)
                    .await;
            }
            "telegram" => {
                return self
                    .telegram_delete(plan, dest, value, received, post)
                    .await;
            }
            _ => {}
        }
        let (method, path, body) = match plan.platform.as_str() {
            "slack" if index > 0 => (
                "POST",
                "/api/files.delete".into(),
                json_bytes(&json!({"file":post}))?,
            ),
            "slack" => (
                "POST",
                "/api/chat.delete".into(),
                json_bytes(&json!({"channel":target,"ts":post}))?,
            ),
            "github" if index > 0 => {
                let (path, sha) = kept_file(post)?;
                (
                    "DELETE",
                    format!("/repos/{}/contents/{path}", repo(&plan.account)?),
                    json_bytes(&json!({"message":"Remove bridge attachment","sha":sha}))?,
                )
            }
            // Every other post is one message, with its files in it.
            _ if index > 0 => return Err(outside()),
            "github" => (
                "DELETE",
                format!(
                    "/repos/{}/issues/comments/{}",
                    repo(&plan.account)?,
                    segment(post)
                ),
                vec![],
            ),
            "discord" => (
                "DELETE",
                format!(
                    "/api/v10/channels/{}/messages/{}",
                    segment(target),
                    segment(post)
                ),
                vec![],
            ),
            "teams" => (
                "DELETE",
                format!(
                    "/v3/conversations/{}/activities/{}",
                    segment(target),
                    segment(post)
                ),
                vec![],
            ),
            _ => return Err(Outcome::CapabilityAbsent.into()),
        };
        let (status, body) = self
            .platform_http(
                plan,
                dest,
                value,
                received,
                method,
                &path,
                "application/json",
                body,
            )
            .await?;
        if plan.platform == "slack" && (200..300).contains(&status) {
            let gone = serde_json::from_slice::<Value>(&body).is_ok_and(|json| {
                matches!(
                    json.get("error").and_then(Value::as_str),
                    Some("message_not_found" | "file_not_found" | "file_deleted")
                )
            });
            if !gone {
                slack_response(&body)?;
            }
        }
        Ok((status, body))
    }
    #[allow(clippy::too_many_arguments)]
    async fn upload_file(
        &self,
        plan: &PlatformPlan,
        dest: &Destination,
        value: &SecretValue,
        received: &crate::usepath::Received,
        target: &str,
        thread: Option<&str>,
        file: &File,
    ) -> Result<Value> {
        match plan.platform.as_str() {
            "matrix" => {
                self.matrix_require_plaintext(plan, dest, value, received, target)
                    .await?;
                let (status, body) = self
                    .matrix_upload(plan, dest, value, received, file)
                    .await?;
                Ok(json!({"url": field(&object(status, &body)?, "/content_uri")?}))
            }
            "telegram" => {
                let (status, body) = self
                    .telegram_post(
                        plan,
                        dest,
                        value,
                        received,
                        target,
                        "",
                        std::slice::from_ref(file),
                    )
                    .await?;
                let reply = object(status, &body)?;
                Ok(json!({"id": reply.pointer("/result/message_id").ok_or_else(fixed_error)?}))
            }
            "slack" => {
                let body = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("filename", &file.name)
                    .append_pair("length", &file.bytes.len().to_string())
                    .finish()
                    .into_bytes();
                let (status, body) = self
                    .platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "POST",
                        "/api/files.getUploadURLExternal",
                        "application/x-www-form-urlencoded",
                        body,
                    )
                    .await?;
                let metadata = object(status, &body)?;
                if metadata.get("ok") != Some(&Value::Bool(true)) {
                    return Err(fixed_error());
                }
                let upload = rtk_net::Destination::parse(&field(&metadata, "/upload_url")?)?;
                let gateway = rtk_net::Destination::parse(&plan.gateway)?;
                if upload.protocol() != rtk_net::Protocol::Https
                    || upload.origin() != gateway.origin()
                {
                    return Err(outside());
                }
                let network = self
                    .network(Some(plan.gateway_pin))
                    .ok_or(Error::from(Outcome::CapabilityAbsent))?;
                let request = HttpRequest::new(
                    http::Method::POST,
                    upload,
                    Zeroizing::new(file.bytes.clone()),
                );
                let response = network
                    .send(
                        request,
                        Limits {
                            request_bytes: MAX_DOCUMENT,
                            response_bytes: MAX_DOCUMENT,
                            ..Default::default()
                        },
                        SendProgress::default(),
                    )
                    .await?;
                received.keep_reply(&response.headers, &response.body);
                if !response.status.is_success() {
                    return Err(Error::unknown("file upload ambiguous"));
                }
                let id = field(&metadata, "/file_id")?;
                let mut share = json!({"files":[{"id":id,"title":file.name}],"channel_id":target});
                if let Some(thread) = thread {
                    share["thread_ts"] = thread.into();
                }
                let payload = json_bytes(&share)?;
                let (status, body) = self
                    .platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "POST",
                        "/api/files.completeUploadExternal",
                        "application/json",
                        payload,
                    )
                    .await
                    .map_err(|_| Error::unknown("file completion ambiguous"))?;
                let done = object(status, &body)
                    .map_err(|_| Error::unknown("file completion ambiguous"))?;
                if done.get("ok") != Some(&Value::Bool(true)) {
                    return Err(Error::unknown("file completion ambiguous"));
                }
                Ok(json!({"id":id}))
            }
            "github" => {
                // A file of its own for each post: a burn takes it back, and nobody else's.
                let digest = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&file.bytes));
                let name: String = file.name.chars().take(64).collect();
                let kept = format!(
                    "{KEPT_FILES}{}/{digest}-{}",
                    effect_id(plan)?,
                    segment(&name)
                );
                let path = format!("/repos/{}/contents/{kept}", repo(&plan.account)?);
                let body = json_bytes(
                    &json!({"message":"Add bridge attachment","content":data_encoding::BASE64.encode(&file.bytes)}),
                )?;
                let (status, bytes) = self
                    .platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "PUT",
                        &path,
                        "application/json",
                        body,
                    )
                    .await?;
                let content = if matches!(status, 409 | 422) {
                    // An earlier attempt of this post whose answer was lost put it there.
                    let (status, bytes) = self
                        .platform_http(
                            plan,
                            dest,
                            value,
                            received,
                            "GET",
                            &path,
                            "application/json",
                            vec![],
                        )
                        .await?;
                    object(status, &bytes)?
                } else {
                    object(status, &bytes)?
                        .get_mut("content")
                        .map(Value::take)
                        .ok_or_else(fixed_error)?
                };
                Ok(
                    json!({"url":field(&content,"/html_url")?,"id":field(&content,"/sha")?,"path":kept}),
                )
            }
            "teams" => {
                let body = json_bytes(
                    &json!({"name":file.name,"type":file.media_type,"originalBase64":data_encoding::BASE64.encode(&file.bytes)}),
                )?;
                let (status, bytes) = self
                    .platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "POST",
                        &format!("/v3/conversations/{}/attachments", segment(target)),
                        "application/json",
                        body,
                    )
                    .await?;
                let id = field(&object(status, &bytes)?, "/id")?;
                let Destination::Origin { origin, .. } = dest else {
                    return Err(outside());
                };
                Ok(
                    json!({"name":file.name,"contentType":file.media_type,"contentUrl":format!("{}{}/v3/attachments/{}/views/original",origin.trim_end_matches('/'),teams_account(&plan.account)?.1,segment(&id))}),
                )
            }
            "sms" => {
                let (content_type, body) = multipart(&[], std::slice::from_ref(file), "file")?;
                let (status, bytes) = self
                    .platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "POST",
                        "/v2/media",
                        &content_type,
                        body,
                    )
                    .await?;
                let response = object(status, &bytes)?;
                Ok(json!({"url":field(&response,"/data/url")?,"id":field(&response,"/data/id")?}))
            }
            "discord" => {
                let payload = json!({"attachments":[{"id":0,"filename":file.name}],"allowed_mentions":{"parse":[]}});
                let (content_type, body) = multipart(
                    &[("payload_json", payload.to_string().as_str())],
                    std::slice::from_ref(file),
                    "files[]",
                )?;
                let (status, bytes) = self
                    .platform_http(
                        plan,
                        dest,
                        value,
                        received,
                        "POST",
                        &format!("/api/v10/channels/{}/messages", segment(target)),
                        &content_type,
                        body,
                    )
                    .await?;
                let response = object(status, &bytes)?;
                Ok(
                    json!({"url":field(&response,"/attachments/0/url")?,"id":field(&response,"/id")?}),
                )
            }
            _ => Err(Outcome::CapabilityAbsent.into()),
        }
    }
}

/// The same request, to `conversation`.
fn addressed(plan: &PlatformPlan, conversation: String) -> Result<PlatformPlan> {
    let mut opened = plan.clone();
    match &mut opened.request {
        Request::Post { target, .. }
        | Request::Upload { target, .. }
        | Request::Delete { target, .. } => *target = conversation,
        _ => return Err(outside()),
    }
    Ok(opened)
}

fn twilio_voice(plan: &PlatformPlan) -> bool {
    plan.platform == "voice" && plan.account.starts_with("AC")
}

fn voice_account(plan: &PlatformPlan) -> Result<(&str, &str)> {
    let (account, number) = plan.account.split_once('/').ok_or_else(outside)?;
    if twilio_voice(plan)
        && (account.len() != 34 || !account[2..].bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(outside());
    }
    Ok((account, number))
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// A voice notice only reaches this branch through the validated closed schema.
fn voice_notice(
    plan: &PlatformPlan,
    to: &str,
    notice: &str,
) -> Result<(String, Vec<u8>, &'static str)> {
    let digits = to.strip_prefix('+').ok_or_else(outside)?;
    if !(7..=15).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(outside());
    }
    let (account, from) = voice_account(plan)?;
    let spoken = rtk_links::notify::spoken(notice.as_bytes()).map_err(|_| outside())?;
    let instructions = format!("<Response><Say>{}</Say><Hangup/></Response>", xml(&spoken));
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Bridge,
        "sending a fixed-schema spoken notice",
        twilio = twilio_voice(plan)
    );
    if twilio_voice(plan) {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("To", to)
            .append_pair("From", from)
            .append_pair("Twiml", &instructions);
        Ok((
            format!("/2010-04-01/Accounts/{account}/Calls.json"),
            form.finish().into_bytes(),
            "application/x-www-form-urlencoded",
        ))
    } else {
        Ok((
            format!("/v2/texml/calls/{}", segment(account)),
            json_bytes(&json!({"From":from,"To":to,"Texml":instructions}))?,
            "application/json",
        ))
    }
}

/// Twilio Call Resource and bidirectional Media Streams (§17.6, §25 E3).
fn twilio_call(plan: &PlatformPlan, command: &PhoneCommand) -> Result<(String, Vec<u8>)> {
    let (account, from) = voice_account(plan)?;
    let base = format!("/2010-04-01/Accounts/{account}/Calls");
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    let connect = |url: &str, say: &str| {
        let callback = plan.gateway.strip_prefix("https://").ok_or_else(outside)?;
        let prefix = format!("wss://{}/media/", callback.trim_end_matches('/'));
        if !url
            .strip_prefix(&prefix)
            .is_some_and(|token| token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(outside());
        }
        Ok(format!(
            "<Response>{say}<Connect><Stream url=\"{}\"/></Connect></Response>",
            xml(url)
        ))
    };
    let path = match command {
        PhoneCommand::Dial { to, stream_url } => {
            form.append_pair("To", to)
                .append_pair("From", from)
                .append_pair("StatusCallback", &plan.gateway)
                .append_pair("Timeout", "30")
                .append_pair("TimeLimit", &LONGEST_CALL_SECS.to_string())
                .append_pair("Twiml", &connect(stream_url, "")?);
            format!("{base}.json")
        }
        PhoneCommand::Speak { call, text, resume } => {
            let say = format!("<Say>{}</Say>", xml(text));
            form.append_pair(
                "Twiml",
                &connect(resume.as_deref().ok_or_else(outside)?, &say)?,
            );
            format!("{base}/{}.json", segment(call))
        }
        PhoneCommand::Reject { call } | PhoneCommand::Hangup { call } => {
            form.append_pair("Status", "completed");
            format!("{base}/{}.json", segment(call))
        }
    };
    Ok((path, form.finish().into_bytes()))
}

/// The voice of [`PhoneCommand::Speak`]: the provider's own, so that no other speech service takes
/// part in a call.
const VOICE: &str = "Telnyx.KokoroTTS.af";
/// A telephone leg nobody ends is ended by the provider.
const LONGEST_CALL_SECS: u32 = 4 * 60 * 60;
/// Telnyx's Call Control API. It ignores a command whose `command_id` it has already taken.
/// <https://developers.telnyx.com/api-reference/call-commands/dial>
fn phone(plan: &PlatformPlan, command: &PhoneCommand) -> Result<(String, Value)> {
    let command_id = effect_id(plan)?;
    let action = |call: &str, action: &str| format!("/v2/calls/{}/actions/{action}", segment(call));
    Ok(match command {
        PhoneCommand::Dial { to, stream_url } => {
            let (application, number) = plan.account.split_once('/').ok_or_else(outside)?;
            // The creator fixed where a call's audio may go; no caller chooses another place.
            if rtk_net::Destination::parse(stream_url)?.origin()
                != rtk_net::Destination::parse(&plan.gateway)?.origin()
            {
                return Err(outside());
            }
            (
                "/v2/calls".into(),
                json!({
                    "connection_id": application,
                    "from": number,
                    "to": to,
                    "timeout_secs": 30,
                    "time_limit_secs": LONGEST_CALL_SECS,
                    "command_id": command_id,
                    "stream_url": stream_url,
                    "stream_track": "inbound_track",
                    "stream_codec": "PCMU",
                    "stream_bidirectional_mode": "rtp",
                    "stream_bidirectional_codec": "PCMU",
                    "stream_bidirectional_sampling_rate": 8000,
                }),
            )
        }
        PhoneCommand::Speak { call, text, .. } => (
            action(call, "speak"),
            json!({"payload": text, "payload_type": "text", "voice": VOICE, "language": "en-US",
                   "command_id": command_id}),
        ),
        PhoneCommand::Reject { call } => (
            action(call, "reject"),
            json!({"cause": "USER_BUSY", "command_id": command_id}),
        ),
        PhoneCommand::Hangup { call } => {
            (action(call, "hangup"), json!({"command_id": command_id}))
        }
    })
}

/// Where a GitHub bridge keeps the files of its posts, in the repository.
const KEPT_FILES: &str = ".ratatoskr/attachments/";
/// The path and blob ID of a file of a GitHub post, as [`file_parts`] named it. Nothing outside the
/// bridge's own directory can be named.
fn kept_file(part: &str) -> Result<(&str, &str)> {
    let (path, sha) = part.rsplit_once('@').ok_or_else(outside)?;
    let own = path.strip_prefix(KEPT_FILES).is_some_and(|rest| {
        rest.split('/').all(|name| {
            !matches!(name, "" | "." | "..")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.%+*".contains(&b))
        })
    });
    if !own || sha.is_empty() || !sha.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(outside());
    }
    Ok((path, sha))
}
/// The names of what a post with files is made of: its text, which `reply` names at `pointer`, and
/// each file.
fn file_parts(
    reply: &[u8],
    pointer: &str,
    files: &[Value],
    name: impl Fn(&Value) -> Result<String>,
) -> Result<Vec<String>> {
    let reply: Value = serde_json::from_slice(reply).map_err(|_| fixed_error())?;
    let text = match reply.pointer(pointer) {
        Some(Value::String(id)) => id.clone(),
        Some(Value::Number(id)) => id.to_string(),
        _ => return Err(fixed_error()),
    };
    std::iter::once(Ok(text))
        .chain(files.iter().map(name))
        .collect()
}
/// The reply that names a whole post: the first message's, and in `bridge_parts` every message the
/// post was made of, so that a deletion reaches its files too.
pub(super) fn whole(first: &[u8], parts: &[String]) -> Result<Zeroizing<Vec<u8>>> {
    let mut reply: Value = serde_json::from_slice(first).map_err(|_| fixed_error())?;
    reply
        .as_object_mut()
        .ok_or_else(fixed_error)?
        .insert("bridge_parts".into(), json!(parts));
    Ok(Zeroizing::new(json_bytes(&reply)?))
}

pub(super) fn effect_id(plan: &PlatformPlan) -> Result<String> {
    Ok(data_encoding::HEXLOWER.encode(
        &plan
            .effect
            .ok_or(Error::from(Outcome::JournalUnavailable))?
            .0,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// §22.8: what a platform answers is untrusted. Only a true `ok` is Slack's consent, and
        /// only a file under the bridge's own directory can be named again.
        #[test]
        fn a_platforms_answer_never_panics_or_names_a_foreign_file(
            ok in prop_oneof![
                Just(json!(true)), Just(json!(false)), Just(json!("true")), Just(json!(1)),
            ],
            id in prop_oneof![
                any::<i64>().prop_map(|id| json!(id)),
                ".{0,32}".prop_map(|id| json!(id)),
                Just(json!(null)),
            ],
            part in prop_oneof![
                ".{0,64}",
                "\\.ratatoskr/attachments/[a-z./%@-]{0,32}@[0-9a-f]{0,8}",
            ],
            raw in prop::collection::vec(any::<u8>(), 0..256),
        ) {
            let reply = json_bytes(&json!({"ok": ok, "id": id, "error": part})).unwrap();
            prop_assert_eq!(slack_response(&reply).is_ok(), ok == json!(true));
            for body in [&reply, &raw] {
                let _ = slack_response(body);
                let _ = object(200, body).map(|value| field(&value, "/id"));
                let _ = whole(body, std::slice::from_ref(&part));
                let _ = file_parts(body, "/id", &[json!({"id": part})], |file| field(file, "/id"));
            }
            if let Ok((path, blob)) = kept_file(&part) {
                prop_assert!(path.starts_with(KEPT_FILES) && !path.contains("/../"));
                prop_assert!(!path.ends_with("/..") && !blob.is_empty());
            }
        }
    }
}
