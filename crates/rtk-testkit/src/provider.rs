//! The providers a bridge's own process meets (§21.2, §17.6): GitHub, Discord with its gateway, Slack
//! with its socket, the two telephony providers, the Bot Framework's connector, Telegram and a Matrix homeserver.
//! Each answers its documented API with its documented shapes and refusals and holds what it accepted, and each can misbehave as
//! the real one does: limit a caller, lose the answer to a request it took, refuse, end a session,
//! repeat and reorder what it delivers.
//!
//! Outbound calls need the provider's own credential in the provider's own form, so an accepted
//! post is proof the credential was used where it is held. Inbound deliveries are built with the
//! provider's own signature over exactly the bytes sent.
use crate::{
    TestCa,
    https::{CloseConnection, HttpsServer},
};
use axum::{
    Extension, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use futures::{SinkExt, StreamExt};
use rand_core::RngCore;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};
use tokio::sync::{broadcast, watch};
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

mod matrix;
mod slack;
mod telegram;
pub mod telephone;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    GitHub,
    Discord,
    Slack,
    Telnyx,
    Twilio,
    Teams,
    Telegram,
    Matrix,
}

/// How the next call to the provider goes wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Refused by the provider's own rate limit; nothing is taken.
    RateLimited,
    /// Taken, and the connection ends before any answer: the caller cannot know.
    LostAnswer,
    /// Refused for good.
    Refused,
}

/// One message the provider holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Posted {
    pub id: String,
    /// The conversation, issue or telephone number it was posted to.
    pub to: String,
    pub text: String,
    pub files: usize,
    pub deleted: bool,
    /// The first message of the thread it was posted in. Slack alone.
    pub thread: Option<String>,
}

/// One HTTP delivery to the bridge, signed by the provider.
#[derive(Clone)]
pub struct Callback {
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Callback {
    /// Deliver to `url`, whose certificate `ca` issued. Returns the status the provider sees.
    pub async fn deliver(&self, ca: &TestCa, url: &str) -> u16 {
        self.answered(ca, url).await.0
    }
    /// The same, with what the answer says.
    pub async fn answered(&self, ca: &TestCa, url: &str) -> (u16, String) {
        let response = self.response(ca, url).await;
        let status = response.status().as_u16();
        (status, response.text().await.unwrap_or_default())
    }
    /// The full response for checking the member's HTTPS surface (§5).
    pub async fn response(&self, ca: &TestCa, url: &str) -> reqwest::Response {
        client(ca)
            .post(url)
            .headers(self.headers.clone())
            .body(self.body.clone())
            .send()
            .await
            .expect("the bridge answers")
    }
}

fn client(ca: &TestCa) -> reqwest::Client {
    reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_der(&ca.cert_der()).expect("the test CA")])
        .no_proxy()
        .build()
        .expect("a client")
}

/// The names the fake knows itself by. They are what the provisioning of a bridge must name.
pub mod known {
    pub const REPOSITORY: &str = "acme/ops";
    pub const ISSUE: &str = "7";
    pub const GUILD: &str = "900000000000000001";
    pub const CHANNEL: &str = "900000000000000002";
    /// Another channel of that server.
    pub const SECOND_CHANNEL: &str = "900000000000000004";
    pub const TEAM: &str = "T0ACME";
    pub const SLACK_CHANNEL: &str = "C0MIRROR";
    pub const BOT: &str = "900000000000000003";
    /// The bridge's own number, and the messaging profile it belongs to.
    pub const NUMBER: &str = "+15550100001";
    pub const PROFILE: &str = "messaging-profile-1";
    /// The Call Control application that number's telephone calls belong to.
    pub const APPLICATION: &str = "1494404757140276705";
    pub const ACCOUNT: &str = "AC00000000000000000000000000000001";
    pub const TENANT: &str = "tenant-1";
    pub const APP: &str = "app-1";
    pub const CONVERSATION: &str = "19:channel@thread.tacv2";
    pub const TELEGRAM_BOT: &str = "acme_bridge_bot";
    pub const TELEGRAM_CHAT: &str = "-1009000000001";
    pub const HOMESERVER: &str = "matrix.example";
    pub const MATRIX_BOT: &str = "@bridge:matrix.example";
    pub const MATRIX_ROOM: &str = "!ops:matrix.example";
}

fn blob(path: &str, sha: &str) -> Value {
    json!({"html_url": format!("https://github.example/{path}"), "sha": sha})
}
struct Session {
    id: String,
    /// Every dispatch of the session, by sequence number, for a resume to replay.
    log: Vec<(u64, Value)>,
}
struct Inner {
    provider: Provider,
    credential: Zeroizing<Vec<u8>>,
    posts: Vec<Posted>,
    faults: VecDeque<Fault>,
    /// Calls that go well before the next fault.
    spared: usize,
    /// Whether everybody can read the repository.
    public: bool,
    next: u64,
    /// Messages people sent the bridge's number, which Twilio's API reports.
    received: BTreeMap<String, Value>,
    media: BTreeMap<String, Vec<u8>>,
    /// Files in the current state of a GitHub repository, by path, each with its blob's ID.
    tree: BTreeMap<String, String>,
    /// Bearer tokens the token endpoint issued.
    tokens: Vec<String>,
    /// The Discord server's channels, as its API shows each.
    channels: BTreeMap<String, Value>,
    session: Option<Session>,
    identified: usize,
    resumed: usize,
    /// Discord commands and buttons someone used, by their ID.
    interactions: BTreeMap<String, Interaction>,
    telegram: telegram::Telegram,
    matrix: matrix::Matrix,
    slack: slack::Slack,
    /// The name and bytes of each file posted to Telegram or Matrix.
    files_received: Vec<(String, Vec<u8>)>,
    legs: Vec<telephone::Leg>,
    /// Commands taken, by the key that makes a repeat of one do nothing.
    commands: Vec<Option<String>>,
    /// How this provider reaches the addresses it is given (Twilio).
    client: reqwest::Client,
    fetched: Vec<Fetched>,
    to_fetch: Vec<String>,
}
/// A file the provider fetched from the address a message named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    pub url: String,
    pub status: u16,
    pub media_type: String,
    pub bytes: Vec<u8>,
}
struct Interaction {
    token: String,
    used: std::time::Instant,
    /// The one answer it took, and how long that was in coming.
    answer: Option<(std::time::Duration, Value)>,
}

pub struct ProviderFake {
    server: HttpsServer,
    state: Arc<Mutex<Inner>>,
    provider: Provider,
    /// Signs inbound deliveries: GitHub's webhook secret, Telnyx's Ed25519 seed, Twilio's auth
    /// token, or the seed of the connector's RSA key.
    signing: Zeroizing<Vec<u8>>,
    connector: Option<Connector>,
    gateway: Option<Gateway>,
}
struct Connector {
    key: rcgen::KeyPair,
    jwks: String,
}
struct Gateway {
    url: String,
    spki: [u8; 32],
    dispatch: broadcast::Sender<(u64, Value)>,
    /// Bumped to end every open connection.
    drop: watch::Sender<u64>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Gateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn lock(state: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}
fn random_hex() -> String {
    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    data_encoding::HEXLOWER.encode(&bytes)
}

impl ProviderFake {
    pub async fn start(ca: &TestCa, provider: Provider) -> Self {
        Self::begin(ca, provider, &[]).await
    }
    /// Slack whose socket is at `hosts` and port 443, a different one each time, as Slack does it.
    /// Whoever runs this may bind that port, and has the names lead to loopback.
    pub async fn slack_at(ca: &TestCa, hosts: &[&str]) -> Self {
        Self::begin(ca, Provider::Slack, hosts).await
    }
    async fn begin(ca: &TestCa, provider: Provider, hosts: &[&str]) -> Self {
        // Assembled at run time: no token-shaped literal is stored in the source.
        let credential = random_hex();
        let signing = match provider {
            // Twilio signs with the account's own auth token.
            Provider::Twilio => credential.clone().into_bytes(),
            Provider::Telnyx | Provider::Discord => {
                rtk_crypto::sha256(random_hex().as_bytes()).to_vec()
            }
            _ => random_hex().into_bytes(),
        };
        let state = Arc::new(Mutex::new(Inner {
            provider,
            credential: Zeroizing::new(credential.into_bytes()),
            posts: Vec::new(),
            tree: BTreeMap::new(),
            faults: VecDeque::new(),
            spared: 0,
            public: false,
            next: 1,
            received: BTreeMap::new(),
            media: BTreeMap::new(),
            tokens: Vec::new(),
            channels: BTreeMap::new(),
            session: None,
            identified: 0,
            resumed: 0,
            interactions: BTreeMap::new(),
            telegram: Default::default(),
            matrix: Default::default(),
            slack: Default::default(),
            files_received: Vec::new(),
            legs: Vec::new(),
            commands: Vec::new(),
            client: client(ca),
            fetched: Vec::new(),
            to_fetch: Vec::new(),
        }));
        let connector = (provider == Provider::Teams).then(Connector::new);
        let jwks = connector
            .as_ref()
            .map(|connector| connector.jwks.clone())
            .unwrap_or_default();
        let server = HttpsServer::start(
            ca,
            Router::new()
                .fallback(answer)
                .layer(Extension(Jwks(jwks)))
                .with_state(state.clone()),
        )
        .await;
        let gateway = match provider {
            Provider::Discord | Provider::Slack => {
                Some(Gateway::start(ca, state.clone(), hosts).await)
            }
            _ => None,
        };
        if let (Provider::Slack, Some(gateway)) = (provider, &gateway) {
            lock(&state).slack_starts(
                server.base_url(),
                if hosts.is_empty() {
                    vec![gateway.url.clone()]
                } else {
                    hosts.iter().map(|host| format!("wss://{host}")).collect()
                },
            );
        }
        Self {
            server,
            state,
            provider,
            signing: Zeroizing::new(signing),
            connector,
            gateway,
        }
    }
    pub fn url(&self) -> String {
        self.server.base_url()
    }
    pub fn spki(&self) -> [u8; 32] {
        self.server.spki()
    }
    /// Where the provider serves received files: Telnyx has an origin of its own for them,
    /// which answers without a credential; Twilio's are on its API.
    pub fn media_url(&self) -> String {
        if self.provider == Provider::Telnyx {
            self.url().replacen("127.0.0.1", "localhost", 1)
        } else {
            self.url()
        }
    }
    /// The gateway's or socket's WebSocket URL and certificate pin (Discord, Slack).
    pub fn gateway(&self) -> (String, [u8; 32]) {
        let gateway = self
            .gateway
            .as_ref()
            .expect("only Discord and Slack have a gateway");
        (gateway.url.clone(), gateway.spki)
    }
    /// The credential the provider's API takes: a token, or the client secret it is minted from.
    pub fn credential(&self) -> Vec<u8> {
        lock(&self.state).credential.to_vec()
    }
    /// The secret GitHub signs its webhook deliveries with.
    pub fn webhook_secret(&self) -> Vec<u8> {
        self.signing.to_vec()
    }
    /// The public key Telnyx's portal shows for its webhooks.
    pub fn public_key(&self) -> String {
        data_encoding::BASE64.encode(self.telnyx_key().verifying_key().as_bytes())
    }
    /// The public key Discord's portal shows for an application.
    pub fn application_key(&self) -> String {
        data_encoding::HEXLOWER.encode(self.telnyx_key().verifying_key().as_bytes())
    }
    fn telnyx_key(&self) -> ed25519_dalek::SigningKey {
        let seed: [u8; 32] = self.signing.as_slice().try_into().expect("a 32-byte seed");
        ed25519_dalek::SigningKey::from_bytes(&seed)
    }
    /// The files in the current state of the GitHub repository.
    pub fn repository_files(&self) -> Vec<String> {
        lock(&self.state).tree.keys().cloned().collect()
    }
    pub fn posts(&self) -> Vec<Posted> {
        lock(&self.state).posts.clone()
    }
    pub fn fail_next(&self, fault: Fault) {
        lock(&self.state).faults.push_back(fault);
    }
    /// The name and bytes of each file posted to Telegram or Matrix, in order.
    pub fn received_files(&self) -> Vec<(String, Vec<u8>)> {
        lock(&self.state).files_received.clone()
    }
    /// The same, once `spared` calls have gone well.
    pub fn fail_after(&self, spared: usize, fault: Fault) {
        let mut state = lock(&self.state);
        state.spared = spared;
        state.faults.push_back(fault);
    }
    /// The repository's owner opens it to everybody, or closes it again.
    pub fn make_public(&self, public: bool) {
        lock(&self.state).public = public;
    }
    /// Faults not yet met.
    pub fn faults_left(&self) -> usize {
        lock(&self.state).faults.len()
    }
    /// What Twilio got from the addresses its messages named.
    pub fn fetched(&self) -> Vec<Fetched> {
        lock(&self.state).fetched.clone()
    }
    /// Fetch `url` as a provider does, now.
    pub async fn fetch(&self, url: &str) -> Fetched {
        let client = lock(&self.state).client.clone();
        fetch(&client, url).await
    }
    /// Refuse every access token issued so far (Teams).
    pub fn expire_tokens(&self) {
        lock(&self.state).tokens.clear();
    }
    /// How often a client identified, and resumed, at the gateway.
    pub fn sessions(&self) -> (usize, usize) {
        let state = lock(&self.state);
        (state.identified, state.resumed)
    }

    /// A signed `issue_comment` delivery. `action` is `created`, `edited` or `deleted`.
    pub fn comment(
        &self,
        action: &str,
        issue: &str,
        comment: u64,
        user: u64,
        text: &str,
    ) -> Callback {
        self.github(
            "issue_comment",
            json!({
                "action": action,
                "issue": {"number": issue.parse::<u64>().expect("an issue number")},
                "comment": {
                    "id": comment,
                    "body": text,
                    "user": {"id": user, "login": format!("user-{user}"), "type": "User"},
                },
                "repository": {"id": 1, "full_name": known::REPOSITORY, "private": true},
                "sender": {"id": user, "login": format!("user-{user}"), "type": "User"},
            }),
        )
    }
    /// GitHub's report of a comment this fake holds, as it sends one for the bridge's own posts.
    pub fn echo(&self, post: &Posted, user: u64) -> Callback {
        self.comment(
            "created",
            &post.to,
            post.id.parse().expect("a comment ID"),
            user,
            &post.text,
        )
    }
    /// The delivery GitHub makes when a webhook is created.
    pub fn github_ping(&self) -> Callback {
        self.github(
            "ping",
            json!({"zen": "Keep it logically awesome.", "hook_id": 1}),
        )
    }
    /// A request of Slack's HTTP mode, signed at `now`: an event is JSON, a command a form.
    pub fn slack_request(&self, body: &str, now: i64) -> Callback {
        let signed = format!("v0:{now}:{body}");
        let tag = rtk_crypto::hmac_sha256(&self.signing, signed.as_bytes());
        let form = !body.starts_with('{');
        Callback {
            headers: headers(&[
                (
                    "content-type",
                    if form {
                        "application/x-www-form-urlencoded"
                    } else {
                        "application/json"
                    },
                ),
                ("x-slack-request-timestamp", &now.to_string()),
                (
                    "x-slack-signature",
                    &format!("v0={}", data_encoding::HEXLOWER.encode(&tag)),
                ),
            ]),
            body: body.as_bytes().to_vec(),
        }
    }
    /// An interaction as Discord sends it to an application that named an address for them.
    pub fn discord_request(&self, body: &Value, now: i64) -> Callback {
        use ed25519_dalek::Signer;
        let body = body.to_string();
        let tag = self.telnyx_key().sign(format!("{now}{body}").as_bytes());
        Callback {
            headers: headers(&[
                ("content-type", "application/json"),
                ("x-signature-timestamp", &now.to_string()),
                (
                    "x-signature-ed25519",
                    &data_encoding::HEXLOWER.encode(&tag.to_bytes()),
                ),
            ]),
            body: body.into_bytes(),
        }
    }
    fn github(&self, event: &str, body: Value) -> Callback {
        let body = body.to_string().into_bytes();
        let tag = data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&self.signing, &body));
        Callback {
            headers: headers(&[
                ("content-type", "application/json"),
                ("user-agent", "GitHub-Hookshot/fake"),
                ("x-github-event", event),
                ("x-github-delivery", &random_hex()),
                ("x-hub-signature-256", &format!("sha256={tag}")),
            ]),
            body,
        }
    }

    /// A text message from `from`, as Telnyx or Twilio delivers it, signed at `now` (Unix
    /// seconds). `event` is the provider's own identity of it: the same one again is a retry.
    pub fn text_message(
        &self,
        callback_url: &str,
        event: &str,
        from: &str,
        text: &str,
        files: &[(&str, &[u8])],
        now: i64,
    ) -> Callback {
        let media: Vec<(String, String)> = files
            .iter()
            .enumerate()
            .map(|(index, (content_type, bytes))| {
                let path = if self.provider == Provider::Twilio {
                    format!(
                        "/2010-04-01/Accounts/{}/Messages/{event}/Media/ME{index}",
                        known::ACCOUNT
                    )
                } else {
                    format!("/inbound/{event}/{index}")
                };
                lock(&self.state).media.insert(path.clone(), bytes.to_vec());
                (
                    format!("{}{path}", self.media_url()),
                    (*content_type).to_owned(),
                )
            })
            .collect();
        let at = time::OffsetDateTime::from_unix_timestamp(now).expect("a time");
        if self.provider == Provider::Twilio {
            use time::format_description::well_known::Rfc2822;
            lock(&self.state).received.insert(
                event.to_owned(),
                json!({
                    "sid": event, "from": from, "to": known::NUMBER, "body": text,
                    "direction": "inbound", "status": "received",
                    "date_created": at.format(&Rfc2822).expect("a date"),
                }),
            );
            let mut fields = vec![
                ("MessageSid".to_owned(), event.to_owned()),
                ("AccountSid".to_owned(), known::ACCOUNT.to_owned()),
                ("From".to_owned(), from.to_owned()),
                ("To".to_owned(), known::NUMBER.to_owned()),
                ("Body".to_owned(), text.to_owned()),
                ("NumMedia".to_owned(), media.len().to_string()),
            ];
            for (index, (url, content_type)) in media.into_iter().enumerate() {
                fields.push((format!("MediaUrl{index}"), url));
                fields.push((format!("MediaContentType{index}"), content_type));
            }
            fields.sort();
            let mut signed = callback_url.to_owned();
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            for (name, value) in &fields {
                signed.push_str(name);
                signed.push_str(value);
                form.append_pair(name, value);
            }
            use hmac::{KeyInit, Mac};
            let mut mac = hmac::Hmac::<sha1::Sha1>::new_from_slice(&self.signing).expect("a key");
            mac.update(signed.as_bytes());
            return Callback {
                headers: headers(&[
                    ("content-type", "application/x-www-form-urlencoded"),
                    (
                        "x-twilio-signature",
                        &data_encoding::BASE64.encode(&mac.finalize().into_bytes()),
                    ),
                ]),
                body: form.finish().into_bytes(),
            };
        }
        let media: Vec<Value> = media
            .into_iter()
            .map(|(url, content_type)| json!({"url": url, "content_type": content_type}))
            .collect();
        self.telnyx(
            json!({"data": {
                "event_type": "message.received", "id": event, "record_type": "event",
                "occurred_at": at.format(&time::format_description::well_known::Rfc3339).expect("a date"),
                "payload": {
                    "id": format!("message-{event}"), "direction": "inbound", "type": "SMS",
                    "messaging_profile_id": known::PROFILE,
                    "from": {"phone_number": from}, "to": [{"phone_number": known::NUMBER}],
                    "text": text, "media": media,
                },
            }}),
            now,
        )
    }
    /// Telnyx's report that a message of the bridge's was delivered.
    pub fn delivery_receipt(&self, event: &str, now: i64) -> Callback {
        let at = time::OffsetDateTime::from_unix_timestamp(now).expect("a time");
        self.telnyx(
            json!({"data": {
                "event_type": "message.finalized", "id": event, "record_type": "event",
                "occurred_at": at.format(&time::format_description::well_known::Rfc3339).expect("a date"),
                "payload": {"id": "message-out", "direction": "outbound"},
            }}),
            now,
        )
    }
    fn telnyx(&self, body: Value, now: i64) -> Callback {
        use ed25519_dalek::Signer;
        let body = body.to_string().into_bytes();
        let signed = [format!("{now}|").as_bytes(), &body].concat();
        let signature = self.telnyx_key().sign(&signed);
        Callback {
            headers: headers(&[
                ("content-type", "application/json"),
                ("telnyx-timestamp", &now.to_string()),
                (
                    "telnyx-signature-ed25519",
                    &data_encoding::BASE64.encode(&signature.to_bytes()),
                ),
            ]),
            body,
        }
    }

    /// A Teams activity in the channel, or in private with the bot, under a connector token
    /// issued at `now` (Unix seconds). In a channel a message reaches a bot only when it
    /// mentions it, so the text carries the mention Teams adds.
    pub fn activity(
        &self,
        kind: &str,
        id: &str,
        user: &str,
        text: &str,
        private: bool,
        now: i64,
    ) -> Callback {
        let service = format!("{}/teams/", self.url());
        let mention = "<at>Bridge</at>";
        let body = json!({
            "type": kind, "id": id, "channelId": "msteams", "serviceUrl": service,
            "timestamp": time::OffsetDateTime::from_unix_timestamp(now).expect("a time")
                .format(&time::format_description::well_known::Rfc3339).expect("a date"),
            "from": {"id": user, "name": user},
            "recipient": {"id": format!("28:{}", known::APP), "name": "Bridge"},
            "conversation": if private {
                json!({"id": format!("a:{user}"), "conversationType": "personal", "tenantId": known::TENANT})
            } else {
                json!({"id": format!("{};messageid=1", known::CONVERSATION), "conversationType": "channel", "isGroup": true, "tenantId": known::TENANT})
            },
            "channelData": {"tenant": {"id": known::TENANT}},
            "text": if private { text.to_owned() } else { format!("{mention} {text}") },
            "entities": if private { json!([]) } else {
                json!([{"type": "mention", "text": mention, "mentioned": {"id": format!("28:{}", known::APP), "name": "Bridge"}}])
            },
        });
        let connector = self.connector.as_ref().expect("only Teams has a connector");
        let token = connector.token(&json!({
            "iss": "https://api.botframework.com", "aud": known::APP, "serviceurl": service,
            "nbf": now - 300, "exp": now + 3600,
        }));
        Callback {
            headers: headers(&[
                ("content-type", "application/json; charset=utf-8"),
                ("authorization", &format!("Bearer {token}")),
            ]),
            body: body.to_string().into_bytes(),
        }
    }

    /// The server has a channel, or a thread in `parent`: type 0 is a text channel, 11 a public
    /// thread and 12 a private one.
    pub fn has_channel(&self, id: &str, name: &str, kind: u8, parent: Option<&str>) {
        let channel = json!({
            "id": id, "guild_id": known::GUILD, "name": name, "type": kind, "parent_id": parent,
        });
        lock(&self.state).channels.insert(id.to_owned(), channel);
    }
    /// Someone writes in the guild's channel, or to the bot in private. Returns the message ID.
    pub fn says(&self, author: &str, text: &str, private: bool) -> String {
        self.says_in(known::CHANNEL, author, text, private)
    }
    /// The same in another channel or thread. As at Discord, the message names no parent.
    pub fn says_in(&self, channel: &str, author: &str, text: &str, private: bool) -> String {
        let id = snowflake();
        let mut message = json!({
            "id": id, "channel_id": if private { format!("dm-{author}") } else { channel.into() },
            "author": {"id": author, "username": author, "bot": false},
            "content": text, "attachments": [],
        });
        if !private {
            message["guild_id"] = known::GUILD.into();
        }
        self.dispatch("MESSAGE_CREATE", message);
        id
    }
    /// Someone uses a slash command in the guild's channel. Their client shows it as failed unless
    /// it is answered over the API within three seconds. Returns the interaction's ID.
    pub fn command(&self, user: &str, name: &str, options: Value) -> String {
        let id = snowflake();
        let token = random_hex();
        lock(&self.state).interactions.insert(
            id.clone(),
            Interaction {
                token: token.clone(),
                used: std::time::Instant::now(),
                answer: None,
            },
        );
        self.dispatch(
            "INTERACTION_CREATE",
            json!({
                "id": id, "application_id": known::BOT, "type": 2, "token": token, "version": 1,
                "guild_id": known::GUILD, "channel_id": known::CHANNEL,
                "member": {"user": {"id": user, "username": user}},
                "data": {"id": "1", "name": name, "type": 1, "options": options},
            }),
        );
        id
    }
    /// What the person who used `interaction` was told, and how long they waited for it.
    pub fn told(&self, interaction: &str) -> Option<(std::time::Duration, Value)> {
        lock(&self.state).interactions[interaction].answer.clone()
    }
    /// The gateway tells of a message this fake holds, as it does for the bot's own.
    pub fn tells(&self, post: &Posted) {
        self.dispatch(
            "MESSAGE_CREATE",
            json!({
                "id": post.id, "channel_id": post.to, "guild_id": known::GUILD,
                "author": {"id": known::BOT, "username": "bridge", "bot": true},
                "content": post.text, "attachments": [],
            }),
        );
    }
    /// Someone edits or deletes a message.
    pub fn changes(&self, kind: &str, id: &str, author: &str, text: &str) {
        self.dispatch(
            kind,
            json!({
                "id": id, "channel_id": known::CHANNEL, "guild_id": known::GUILD,
                "author": {"id": author, "username": author, "bot": false}, "content": text,
            }),
        );
    }
    /// Send the last dispatch again under its own sequence number, as a resumed session can.
    pub fn repeat_last(&self) {
        let last = lock(&self.state)
            .session
            .as_ref()
            .and_then(|session| session.log.last().cloned());
        if let (Some(last), Some(gateway)) = (last, &self.gateway) {
            let _ = gateway.dispatch.send(last);
        }
    }
    /// End every gateway connection. A session outlives its connection, and what is said
    /// meanwhile is replayed to a client that resumes it, unless `forget`.
    pub fn disconnect(&self, forget: bool) {
        if forget {
            lock(&self.state).session = None;
        }
        if let Some(gateway) = &self.gateway {
            gateway.drop.send_modify(|count| *count += 1);
        }
    }
    fn dispatch(&self, kind: &str, data: Value) {
        let gateway = self.gateway.as_ref().expect("only Discord has a gateway");
        let entry = {
            let mut state = lock(&self.state);
            let session = state.session.get_or_insert_with(|| Session {
                id: random_hex(),
                log: Vec::new(),
            });
            let sequence = session.log.last().map_or(1, |(last, _)| *last) + 1;
            let entry = (
                sequence,
                json!({"op": 0, "s": sequence, "t": kind, "d": data}),
            );
            session.log.push(entry.clone());
            entry
        };
        let _ = gateway.dispatch.send(entry);
    }
}

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    pairs
        .iter()
        .map(|(name, value)| {
            (
                axum::http::HeaderName::from_static(name),
                value.parse().expect("a header value"),
            )
        })
        .collect()
}
/// A Discord ID for now: its high bits are its creation time, which readers rely on.
fn snowflake() -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_millis() as u64;
    let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    (((now - 1_420_070_400_000) << 22) | (serial & 0x3f_ffff)).to_string()
}

impl Connector {
    fn new() -> Self {
        let key =
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
                .expect("an RSA key");
        // The modulus and exponent out of the PKCS#1 public key, a SEQUENCE of two INTEGERs.
        let der = key.public_key_raw().to_vec();
        let mut rest = der.as_slice();
        let mut fields = crate::smime::element(&mut rest).1;
        let modulus = crate::smime::element(&mut fields).1;
        let exponent = crate::smime::element(&mut fields).1;
        let encode = |bytes: &[u8]| {
            let start = bytes.iter().take_while(|byte| **byte == 0).count();
            data_encoding::BASE64URL_NOPAD.encode(&bytes[start..])
        };
        let jwks = json!({"keys": [{
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "connector-1",
            "n": encode(modulus), "e": encode(exponent), "endorsements": ["msteams"],
        }]})
        .to_string();
        Self { key, jwks }
    }
    fn token(&self, claims: &Value) -> String {
        use rcgen::SigningKey;
        let encode =
            |value: &Value| data_encoding::BASE64URL_NOPAD.encode(value.to_string().as_bytes());
        let signed = format!(
            "{}.{}",
            encode(&json!({"alg": "RS256", "typ": "JWT", "kid": "connector-1"})),
            encode(claims)
        );
        let signature = self.key.sign(signed.as_bytes()).expect("a signature");
        format!(
            "{signed}.{}",
            data_encoding::BASE64URL_NOPAD.encode(&signature)
        )
    }
}

#[derive(Clone)]
struct Jwks(String);

fn json_reply(status: u16, body: Value) -> Response {
    (
        StatusCode::from_u16(status).expect("a status"),
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// As Twilio does: it asks for the headers first, then for the file.
async fn fetch(client: &reqwest::Client, url: &str) -> Fetched {
    let _ = client.head(url).send().await;
    let response = client.get(url).send().await.expect("the address answers");
    Fetched {
        url: url.to_owned(),
        status: response.status().as_u16(),
        media_type: response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
        bytes: response.bytes().await.unwrap_or_default().to_vec(),
    }
}

async fn answer(
    State(state): State<Arc<Mutex<Inner>>>,
    Extension(close): Extension<CloseConnection>,
    Extension(Jwks(jwks)): Extension<Jwks>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let answered = {
        let mut held = lock(&state);
        let answered = held.answer(&method, &uri, &headers, &body, &jwks);
        for url in std::mem::take(&mut held.to_fetch) {
            let (client, state) = (held.client.clone(), state.clone());
            // After the message was accepted, in Twilio's own time.
            tokio::spawn(async move {
                let file = fetch(&client, &url).await;
                lock(&state).fetched.push(file);
            });
        }
        answered
    };
    match answered {
        Some(response) => response,
        None => {
            close.now();
            std::future::pending().await
        }
    }
}

impl Inner {
    fn answer(
        &mut self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
        jwks: &str,
    ) -> Option<Response> {
        let path = uri.path();
        // What the connector publishes, and media links, are public.
        if self.provider == Provider::Teams && method == Method::GET {
            if path == "/v1/.well-known/openidconfiguration" {
                let host = headers
                    .get("host")
                    .and_then(|host| host.to_str().ok())
                    .unwrap_or("");
                return Some(json_reply(
                    200,
                    json!({
                        "issuer": "https://api.botframework.com",
                        "jwks_uri": format!("https://{host}/v1/.well-known/keys"),
                        "id_token_signing_alg_values_supported": ["RS256"],
                    }),
                ));
            }
            if path == "/v1/.well-known/keys" {
                return Some(json_reply(
                    200,
                    serde_json::from_str(jwks).expect("the key set"),
                ));
            }
        }
        let query = uri.query().unwrap_or("");
        if self.provider == Provider::Telegram {
            return self.telegram(path, query, headers, body);
        }
        if self.provider == Provider::Slack {
            return self.slack(method, path, headers, body);
        }
        let authorization = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok());
        if self.provider == Provider::Matrix && self.authorized(authorization) {
            return self.matrix(method, path, query, headers, body);
        }
        if self.provider == Provider::Telnyx
            && method == Method::GET
            && let Some(bytes) = self.media.get(path)
        {
            assert!(
                authorization.is_none(),
                "a public media link is not sent the API key"
            );
            return Some(bytes.clone().into_response());
        }
        if self.provider == Provider::Teams && path.ends_with("/oauth2/v2.0/token") {
            let form: BTreeMap<String, String> =
                url::form_urlencoded::parse(body).into_owned().collect();
            if form.get("client_secret").map(String::as_bytes) != Some(&self.credential[..])
                || form.get("client_id").map(String::as_str) != Some(known::APP)
                || form.get("grant_type").map(String::as_str) != Some("client_credentials")
                || form.get("scope").map(String::as_str)
                    != Some("https://api.botframework.com/.default")
            {
                return Some(json_reply(401, json!({"error": "invalid_client"})));
            }
            let token = random_hex();
            self.tokens.push(token.clone());
            return Some(json_reply(
                200,
                json!({"token_type": "Bearer", "expires_in": 3599, "access_token": token}),
            ));
        }
        if let Some(rest) = path.strip_prefix("/api/v10/interactions/") {
            assert!(
                authorization.is_none(),
                "an interaction's own token authorizes its answer"
            );
            return Some(self.told(rest, body));
        }
        if !self.authorized(authorization) {
            return Some(json_reply(401, json!({"message": "Bad credentials"})));
        }
        if method == Method::GET {
            return Some(self.read(path));
        }
        // Opening a conversation with one user changes nothing anyone sees.
        if let Some(opened) = self.open(path, body) {
            return Some(opened);
        }
        let fault = if self.spared > 0 {
            self.spared -= 1;
            None
        } else {
            self.faults.pop_front()
        };
        match fault {
            Some(Fault::RateLimited) => return Some(self.limited()),
            Some(Fault::Refused) => return Some(json_reply(403, json!({"message": "Forbidden"}))),
            Some(Fault::LostAnswer) => {
                let _ = self.write(method, path, headers, body);
                return None;
            }
            None => {}
        }
        Some(self.write(method, path, headers, body))
    }

    /// `{id}/{token}/callback`: one answer, within three seconds of its use.
    fn told(&mut self, path: &str, body: &[u8]) -> Response {
        let mut parts = path.split('/');
        let (id, token) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let faulty = self.faults.pop_front().is_some();
        let known = self
            .interactions
            .get_mut(id)
            .filter(|held| held.token == token && parts.next() == Some("callback"))
            .filter(|held| held.used.elapsed() < std::time::Duration::from_secs(3));
        let Some(interaction) = known else {
            return json_reply(
                404,
                json!({"code": 10062, "message": "Unknown interaction"}),
            );
        };
        if faulty {
            return json_reply(500, json!({"message": "Internal Server Error"}));
        }
        if interaction.answer.is_some() {
            return json_reply(
                400,
                json!({"code": 40060, "message": "Interaction has already been acknowledged."}),
            );
        }
        let answer = serde_json::from_slice(body).expect("a JSON answer");
        interaction.answer = Some((interaction.used.elapsed(), answer));
        StatusCode::NO_CONTENT.into_response()
    }

    fn authorized(&self, authorization: Option<&str>) -> bool {
        let Some(authorization) = authorization else {
            return false;
        };
        let credential = String::from_utf8_lossy(&self.credential);
        match self.provider {
            Provider::GitHub | Provider::Telnyx | Provider::Matrix => {
                authorization == format!("Bearer {credential}")
            }
            // Telegram's token is in the path; Slack judges its two by the call.
            Provider::Telegram | Provider::Slack => false,
            Provider::Discord => authorization == format!("Bot {credential}"),
            Provider::Twilio => {
                let login = format!("{}:{credential}", known::ACCOUNT);
                authorization == format!("Basic {}", data_encoding::BASE64.encode(login.as_bytes()))
            }
            Provider::Teams => authorization
                .strip_prefix("Bearer ")
                .is_some_and(|token| self.tokens.iter().any(|issued| issued == token)),
        }
    }

    fn limited(&self) -> Response {
        match self.provider {
            // GitHub's secondary limit is a 403 that names when to come back.
            Provider::GitHub => (
                StatusCode::FORBIDDEN,
                [("retry-after", "1"), ("content-type", "application/json")],
                r#"{"message":"You have exceeded a secondary rate limit"}"#,
            )
                .into_response(),
            _ => (
                StatusCode::TOO_MANY_REQUESTS,
                [("retry-after", "1"), ("content-type", "application/json")],
                r#"{"message":"You are being rate limited.","retry_after":1.0,"global":false}"#,
            )
                .into_response(),
        }
    }

    fn read(&self, path: &str) -> Response {
        if self.provider == Provider::Twilio {
            if let Some(bytes) = self.media.get(path) {
                return bytes.clone().into_response();
            }
            let prefix = format!("/2010-04-01/Accounts/{}/Messages/", known::ACCOUNT);
            if let Some(message) = path
                .strip_prefix(&prefix)
                .and_then(|sid| sid.strip_suffix(".json"))
                .and_then(|sid| self.received.get(sid))
            {
                return json_reply(200, message.clone());
            }
        }
        if self.provider == Provider::GitHub && path == format!("/repos/{}", known::REPOSITORY) {
            return json_reply(
                200,
                json!({"full_name": known::REPOSITORY, "private": !self.public}),
            );
        }
        if let Some(sha) = self.tree.get(path) {
            return json_reply(200, blob(path, sha));
        }
        if let Some(channel) = path
            .strip_prefix("/api/v10/channels/")
            .and_then(|id| self.channels.get(id))
        {
            return json_reply(200, channel.clone());
        }
        json_reply(404, json!({"message": "Not Found"}))
    }

    fn open(&self, path: &str, body: &[u8]) -> Option<Response> {
        let request: Value = serde_json::from_slice(body).ok()?;
        match self.provider {
            Provider::Discord if path == "/api/v10/users/@me/channels" => {
                let user = request["recipient_id"].as_str()?;
                Some(json_reply(
                    200,
                    json!({"id": format!("dm-{user}"), "type": 1}),
                ))
            }
            Provider::Teams if path == "/teams/v3/conversations" => {
                assert_eq!(request["bot"]["id"], format!("28:{}", known::APP));
                assert_eq!(request["tenantId"], known::TENANT);
                let user = request["members"][0]["id"].as_str()?;
                Some(json_reply(201, json!({"id": format!("a:{user}")})))
            }
            _ => None,
        }
    }

    fn write(&mut self, method: &Method, path: &str, headers: &HeaderMap, body: &[u8]) -> Response {
        if method == Method::DELETE && path.contains("/contents/") {
            let asked: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            return match self.tree.get(path) {
                Some(sha) if asked["sha"] == **sha => {
                    self.tree.remove(path);
                    json_reply(200, json!({"content": null}))
                }
                Some(_) => json_reply(409, json!({"message": "does not match"})),
                None => json_reply(404, json!({"message": "Not Found"})),
            };
        }
        if method == Method::DELETE {
            let id = path.rsplit('/').next().unwrap_or("");
            let known = match self.provider {
                Provider::GitHub => {
                    path == format!("/repos/{}/issues/comments/{id}", known::REPOSITORY)
                }
                Provider::Discord => self.posts.iter().any(|post| {
                    path == format!("/api/v10/channels/{}/messages/{}", post.to, post.id)
                }),
                Provider::Teams => path.starts_with("/teams/v3/conversations/"),
                // A telephony provider has no request that takes a text message back.
                Provider::Telnyx | Provider::Twilio => false,
                Provider::Telegram | Provider::Matrix | Provider::Slack => false,
            };
            return match self
                .posts
                .iter_mut()
                .find(|post| known && post.id == id && !post.deleted)
            {
                Some(post) => {
                    post.deleted = true;
                    StatusCode::NO_CONTENT.into_response()
                }
                None => json_reply(404, json!({"message": "Not Found"})),
            };
        }
        let json: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let segments: Vec<String> = path
            .split('/')
            .skip(1)
            .map(|segment| {
                // Path segments arrive form-encoded; the form parser decodes them.
                url::form_urlencoded::parse(format!("s={segment}").as_bytes())
                    .next()
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default()
            })
            .collect();
        let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
        if self.provider == Provider::Telnyx
            && let Some(answer) = self.call_control(&segments, &json)
        {
            return answer;
        }
        let taken = match (self.provider, segments.as_slice()) {
            (Provider::GitHub, ["repos", owner, repo, "issues", issue, "comments"])
                if format!("{owner}/{repo}") == known::REPOSITORY =>
            {
                json["body"]
                    .as_str()
                    .map(|text| ((*issue).to_owned(), text.to_owned(), 0))
            }
            (Provider::GitHub, ["repos", _, _, "contents", ..]) if method == Method::PUT => {
                if self.tree.contains_key(path) {
                    return json_reply(422, json!({"message": "\"sha\" wasn't supplied."}));
                }
                self.next += 1;
                let sha = format!("b10b{}", self.next);
                let content = blob(path, &sha);
                self.tree.insert(path.to_owned(), sha);
                return json_reply(201, json!({"content": content}));
            }
            (Provider::Discord, ["api", "v10", "channels", channel, "messages"]) => {
                let multipart = headers
                    .get("content-type")
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.starts_with("multipart/form-data"));
                if multipart {
                    let text = String::from_utf8_lossy(body);
                    let payload = text
                        .split("\r\n\r\n")
                        .nth(1)
                        .and_then(|rest| rest.split("\r\n--").next())
                        .and_then(|payload| serde_json::from_str::<Value>(payload).ok())
                        .unwrap_or(Value::Null);
                    payload["content"].as_str().map(|content| {
                        (
                            (*channel).to_owned(),
                            content.to_owned(),
                            payload["attachments"].as_array().map_or(0, Vec::len),
                        )
                    })
                } else {
                    assert_eq!(
                        json["allowed_mentions"]["parse"],
                        json!([]),
                        "mirrored text mentions nobody"
                    );
                    json["content"]
                        .as_str()
                        .filter(|content| content.chars().count() <= 2000)
                        .map(|content| ((*channel).to_owned(), content.to_owned(), 0))
                }
            }
            (Provider::Telnyx, ["v2", "messages"]) if json["from"] == known::NUMBER => {
                match (json["to"].as_str(), json["text"].as_str()) {
                    (Some(to), Some(text)) => Some((
                        to.to_owned(),
                        text.to_owned(),
                        json["media_urls"].as_array().map_or(0, Vec::len),
                    )),
                    _ => None,
                }
            }
            (Provider::Telnyx, ["v2", "media"]) => {
                return json_reply(
                    200,
                    json!({"data": {
                        "id": "media-1", "url": format!("https://media.telnyx.example/{}", self.next),
                    }}),
                );
            }
            (Provider::Twilio, ["2010-04-01", "Accounts", account, "Messages.json"])
                if *account == known::ACCOUNT =>
            {
                let form: BTreeMap<String, String> =
                    url::form_urlencoded::parse(body).into_owned().collect();
                let media: Vec<String> = url::form_urlencoded::parse(body)
                    .filter(|(name, _)| name == "MediaUrl")
                    .map(|(_, url)| url.into_owned())
                    .collect();
                let files = media.len();
                let taken = (form.get("From").map(String::as_str) == Some(known::NUMBER)
                    && files <= 10)
                    .then(|| Some((form.get("To")?.clone(), form.get("Body")?.clone(), files)))
                    .flatten()
                    .filter(|(_, text, _)| text.chars().count() <= 1600);
                if taken.is_some() {
                    self.to_fetch.extend(media);
                }
                taken
            }
            (Provider::Teams, ["teams", "v3", "conversations", conversation, "activities"])
                if json["type"] == "message" =>
            {
                json["text"].as_str().map(|text| {
                    (
                        (*conversation).to_owned(),
                        text.to_owned(),
                        json["attachments"].as_array().map_or(0, Vec::len),
                    )
                })
            }
            (Provider::Teams, ["teams", "v3", "conversations", _, "attachments"]) => {
                return json_reply(201, json!({"id": "attachment-1"}));
            }
            _ => return json_reply(404, json!({"message": "Not Found"})),
        };
        let Some((to, text, files)) = taken else {
            return json_reply(422, json!({"message": "Validation Failed"}));
        };
        let id = if self.provider == Provider::Discord {
            snowflake()
        } else {
            self.next.to_string()
        };
        self.next += 1;
        self.posts.push(Posted {
            id: id.clone(),
            to,
            text,
            files,
            deleted: false,
            thread: None,
        });
        match self.provider {
            Provider::GitHub => json_reply(
                201,
                json!({"id": id.parse::<u64>().expect("a comment ID"), "body": json["body"]}),
            ),
            Provider::Telnyx => json_reply(200, json!({"data": {"id": id}})),
            Provider::Twilio => json_reply(201, json!({"sid": id, "status": "queued"})),
            _ => json_reply(200, json!({"id": id})),
        }
    }
}

impl Gateway {
    async fn start(ca: &TestCa, state: Arc<Mutex<Inner>>, hosts: &[&str]) -> Self {
        let (certificate, port) = if hosts.is_empty() {
            (ca.issue_localhost(), 0)
        } else {
            (ca.issue_server(hosts), 443)
        };
        let spki = rtk_net::tls::SpkiPin::from_certificate(certificate.chain()[0].as_ref())
            .expect("the gateway certificate")
            .0;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("a loopback port");
        let url = format!(
            "wss://127.0.0.1:{}",
            listener.local_addr().expect("bound").port()
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(certificate.server_config()));
        let slack = lock(&state).provider == Provider::Slack;
        let (dispatch, _) = broadcast::channel(256);
        let (drop, dropped) = watch::channel(0);
        let sender = dispatch.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                while connections.try_join_next().is_some() {}
                let Ok((tcp, _)) = listener.accept().await else {
                    continue;
                };
                let (acceptor, state) = (acceptor.clone(), state.clone());
                let (events, mut dropped) = (sender.subscribe(), dropped.clone());
                connections.spawn(async move {
                    dropped.mark_unchanged();
                    if slack {
                        slack::converse(tcp, acceptor, state, events, dropped).await;
                        return;
                    }
                    tokio::select! {
                        _ = dropped.changed() => {}
                        _ = converse(tcp, acceptor, state, events) => {}
                    }
                });
            }
        });
        Self {
            url,
            spki,
            dispatch,
            drop,
            task,
        }
    }
}

/// One gateway connection: hello, identify or resume, then dispatches and heartbeats.
async fn converse(
    tcp: tokio::net::TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    state: Arc<Mutex<Inner>>,
    mut events: broadcast::Receiver<(u64, Value)>,
) -> Option<()> {
    let tls = acceptor.accept(tcp).await.ok()?;
    let mut socket = tokio_tungstenite::accept_async(tls).await.ok()?;
    let text = |value: &Value| Message::Text(value.to_string().into());
    socket
        .send(text(&json!({"op": 10, "d": {"heartbeat_interval": 5000}})))
        .await
        .ok()?;
    let mut sent = 0;
    loop {
        let opening: Value =
            serde_json::from_slice(&socket.next().await?.ok()?.into_data()).ok()?;
        let outcome = {
            let mut state = lock(&state);
            if opening["op"] == 1 {
                None
            } else if opening["d"]["token"].as_str().map(str::as_bytes)
                != Some(&state.credential[..])
            {
                return None;
            } else if opening["op"] == 6 {
                let after = opening["d"]["seq"].as_u64()?;
                let replay = state
                    .session
                    .as_ref()
                    .filter(|session| {
                        Some(session.id.as_str()) == opening["d"]["session_id"].as_str()
                    })
                    .map(|session| {
                        session
                            .log
                            .iter()
                            .filter(|(sequence, _)| *sequence > after)
                            .cloned()
                            .collect::<Vec<_>>()
                    });
                if replay.is_some() {
                    state.resumed += 1;
                }
                sent = after;
                Some(replay)
            } else {
                // A new session begins with nothing of the last: what was said between them is
                // not replayed.
                state.identified += 1;
                let session = Session {
                    id: random_hex(),
                    log: vec![(1, Value::Null)],
                };
                let ready = json!({"op": 0, "s": 1, "t": "READY", "d": {
                    "session_id": session.id, "v": 10, "user": {"id": known::BOT},
                }});
                state.session = Some(session);
                Some(Some(vec![(1, ready)]))
            }
        };
        match outcome {
            None => socket.send(text(&json!({"op": 11}))).await.ok()?,
            Some(None) => {
                socket
                    .send(text(&json!({"op": 9, "d": false})))
                    .await
                    .ok()?;
                return None;
            }
            Some(Some(replay)) => {
                for (sequence, event) in replay {
                    sent = sequence;
                    socket.send(text(&event)).await.ok()?;
                }
                break;
            }
        }
    }
    loop {
        tokio::select! {
            event = events.recv() => {
                let (sequence, event) = event.ok()?;
                // Replayed already on resume.
                if sequence >= sent {
                    sent = sequence;
                    socket.send(text(&event)).await.ok()?;
                }
            }
            frame = socket.next() => {
                let frame: Value = serde_json::from_slice(&frame?.ok()?.into_data()).ok()?;
                if frame["op"] == 1 {
                    socket.send(text(&json!({"op": 11}))).await.ok()?;
                }
            }
        }
    }
}
