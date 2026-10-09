//! Authenticated provider bytes → data-only SDK handoff (I1–I3). No inbound command executes.
use crate::error::{malformed, mapped};
use crate::identity::{Account, Identities, Operation};
use crate::store::{BridgeStore, check_id};
use crate::{Error, Platform, Result};
use rtk_crypto::{ComputePool, SigningKey};
#[cfg(feature = "slack")]
use rtk_types::SecretHandleId;
use rtk_types::{Outcome, PrincipalId, RegistrationId, Timestamp};
use rtk_webhooks::signing::MacAdapter;
#[cfg(feature = "slack")]
use rtk_webhooks::signing::MacInput;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use zeroize::Zeroizing;

pub const MAX_EVENT: usize = 256 * 1024;
pub enum Verifier {
    #[cfg(feature = "slack")]
    Slack {
        signing_secret: SecretHandleId,
    },
    #[cfg(feature = "github")]
    Github {
        registration: rtk_webhooks::ingest::IngestRegistration,
    },
    #[cfg(feature = "discord")]
    Discord {
        key: [u8; 32],
    },
    #[cfg(feature = "sms")]
    Telnyx {
        registration: rtk_webhooks::ingest::IngestRegistration,
    },
    #[cfg(feature = "teams")]
    Teams(TeamsKeys),
    Unavailable,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trust {
    BridgeAsserted,
    Linked {
        principal: PrincipalId,
        via: String,
        on_behalf_of: PrincipalId,
    },
    MemberVerified {
        principal: PrincipalId,
    },
}
#[derive(Clone, Serialize, Deserialize)]
pub struct InboundMessage {
    pub account: Account,
    pub thread: String,
    pub text: String,
    pub operation: Option<Operation>,
    pub trust: Trust,
    /// URLs are untrusted data. The attachment assembler fetches through rtk-net and calls
    /// Endpoint::prepare_attachment; URLs are never directly injected into a native command.
    pub attachment_urls: Vec<String>,
}
impl InboundMessage {
    pub fn rights(&self) -> std::collections::BTreeSet<rtk_policy::Right> {
        rtk_policy::guest_rights()
    }
    pub fn wake(&self) -> rtk_types::WakeLevel {
        rtk_types::WakeLevel::None
    }
    pub fn can_approve(&self) -> bool {
        false
    }
}
/// Construction is private: neither an HTTP route nor a test can mark unsigned bytes valid.
pub struct VerifiedEvent {
    platform: Platform,
    source: String,
    id: String,
    post: String,
    body: Zeroizing<Vec<u8>>,
}
impl VerifiedEvent {
    pub fn message(&self) -> Result<InboundMessage> {
        let json = if self.platform == Platform::Slack {
            slack_json(&self.body)?
        } else {
            serde_json::from_slice(&self.body).map_err(malformed)?
        };
        parse_message(self.platform, &json)
    }
    pub fn event_id(&self) -> &str {
        &self.id
    }
    pub fn platform(&self) -> Platform {
        self.platform
    }
}
#[cfg(any(feature = "slack", feature = "discord", feature = "teams"))]
fn header<'a>(headers: &'a http::HeaderMap, name: &str) -> Result<&'a str> {
    if headers.get_all(name).iter().count() != 1 {
        return Err(Outcome::SignatureInvalid.into());
    }
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or(Error(Outcome::SignatureInvalid))
}
fn text_at<'a>(v: &'a serde_json::Value, pointer: &str) -> Result<&'a str> {
    v.pointer(pointer)
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty() && v.len() <= 256)
        .ok_or(Error(Outcome::Malformed))
}
fn id_at(v: &serde_json::Value, pointer: &str) -> Result<String> {
    let v = v.pointer(pointer).ok_or(Error(Outcome::Malformed))?;
    let id = if let Some(s) = v.as_str() {
        s.to_owned()
    } else if let Some(n) = v.as_u64() {
        n.to_string()
    } else {
        return Err(Outcome::Malformed.into());
    };
    check_id(&id)?;
    Ok(id)
}
impl Verifier {
    // All real match arms are removed in a build without HTTP ingest features.
    #[allow(unreachable_code, unused_variables)]
    pub async fn verify(
        &self,
        source: &str,
        headers: &http::HeaderMap,
        body: Zeroizing<Vec<u8>>,
        now: Timestamp,
        mac: &impl MacAdapter,
        pool: &ComputePool,
    ) -> Result<VerifiedEvent> {
        if body.len() > MAX_EVENT {
            return Err(Outcome::Malformed.into());
        }
        check_id(source)?;
        #[allow(unused_variables)]
        let (platform, id, post) = match self {
            #[cfg(feature = "slack")]
            Self::Slack { signing_secret } => {
                let timestamp = header(headers, "x-slack-request-timestamp")?;
                let stamp = rtk_webhooks::signing::parse_timestamp(timestamp).map_err(mapped)?;
                if !rtk_webhooks::signing::fresh(stamp, now) {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let sig = header(headers, "x-slack-signature")?
                    .strip_prefix("v0=")
                    .ok_or(Error(Outcome::SignatureInvalid))?;
                if sig.len() != 64 {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let tag = data_encoding::HEXLOWER
                    .decode(sig.as_bytes())
                    .map_err(malformed)?;
                let mut signed = Zeroizing::new(format!("v0:{timestamp}:").into_bytes());
                signed.extend_from_slice(&body);
                if !mac
                    .verify(*signing_secret, MacInput::Github { body: &signed }, &tag)
                    .await
                    .map_err(mapped)?
                {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let json = slack_json(&body)?;
                if json.pointer("/event/bot_id").is_some()
                    || json.pointer("/event/subtype").and_then(|v| v.as_str())
                        == Some("bot_message")
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                (
                    Platform::Slack,
                    id_at(&json, "/event_id")?,
                    id_at(&json, "/event/ts")?,
                )
            }
            #[cfg(feature = "github")]
            Self::Github { registration } => {
                let verified = registration
                    .verify(headers, body.clone(), now, mac, pool)
                    .await
                    .map_err(mapped)?;
                let json: serde_json::Value = serde_json::from_slice(&body).map_err(malformed)?;
                (
                    Platform::Github,
                    verified.payload().event_id.clone(),
                    id_at(&json, "/comment/id")?,
                )
            }
            #[cfg(feature = "discord")]
            Self::Discord { key } => {
                let timestamp = header(headers, "x-signature-timestamp")?;
                if !rtk_webhooks::signing::fresh(
                    rtk_webhooks::signing::parse_timestamp(timestamp).map_err(mapped)?,
                    now,
                ) {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let tag = header(headers, "x-signature-ed25519")?;
                if tag.len() != 128 {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let sig = ed25519_dalek::Signature::from_slice(
                    &data_encoding::HEXLOWER
                        .decode(tag.as_bytes())
                        .map_err(malformed)?,
                )
                .map_err(malformed)?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(malformed)?;
                let mut bytes = Zeroizing::new(timestamp.as_bytes().to_vec());
                bytes.extend_from_slice(&body);
                pool.submit(move || key.verify_strict(&bytes, &sig))
                    .map_err(mapped)?
                    .await
                    .map_err(mapped)?
                    .map_err(|_| Error(Outcome::SignatureInvalid))?;
                let json: serde_json::Value = serde_json::from_slice(&body).map_err(malformed)?;
                let id = id_at(&json, "/id")?;
                (Platform::Discord, id.clone(), id)
            }
            #[cfg(feature = "sms")]
            Self::Telnyx { registration } => {
                let event = registration
                    .verify(headers, body.clone(), now, mac, pool)
                    .await
                    .map_err(mapped)?;
                let json: serde_json::Value = serde_json::from_slice(&body).map_err(malformed)?;
                (
                    Platform::Sms,
                    event.payload().event_id.clone(),
                    id_at(&json, "/data/payload/id")?,
                )
            }
            #[cfg(feature = "teams")]
            Self::Teams(keys) => {
                keys.verify(header(headers, "authorization")?, now, pool)
                    .await?;
                let json: serde_json::Value = serde_json::from_slice(&body).map_err(malformed)?;
                let id = id_at(&json, "/id")?;
                (Platform::Teams, id.clone(), id)
            }
            Self::Unavailable => return Err(Outcome::CapabilityAbsent.into()),
        };
        Ok(VerifiedEvent {
            platform,
            source: source.into(),
            id,
            post,
            body,
        })
    }
}
/// The bridge's verifier key is bound to IngestRoute.verifier by the endpoint assembler.
pub struct Ingest {
    pub store: BridgeStore,
    pub identities: Identities,
    pub registration: RegistrationId,
    pub signer: Arc<SigningKey>,
}
impl Ingest {
    pub async fn accept(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        event: VerifiedEvent,
        namespace: &str,
        now: Timestamp,
    ) -> Result<rtk_sdk::OutboxId> {
        if self
            .store
            .is_own_post(event.platform, namespace, &event.post)
            .await?
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let mut message = event.message()?;
        if message.account.workspace != namespace {
            return Err(Outcome::TargetMismatch.into());
        }
        if let Some(link) = self.identities.linked(&message.account).await? {
            message.trust = Trust::Linked {
                principal: link.principal,
                via: "bridge".into(),
                on_behalf_of: link.principal,
            };
        }
        let at = self
            .store
            .receive_time(
                event.source,
                event.id.clone(),
                rtk_crypto::sha256(&event.body),
                now,
            )
            .await?;
        // JSON is data inside the authenticated envelope. In particular commands cannot
        // become Payload::Request or gain wake authority through this handoff.
        let content = serde_json::to_vec(&message).map_err(malformed)?;
        let event = rtk_proto::Signed::sign(
            rtk_sdk::IngestEvent {
                registration: self.registration,
                event_id: event.id,
                received_at: at,
                content,
            },
            &self.signer,
        )
        .map_err(mapped)?;
        endpoint.ingest_event(event).await.map_err(mapped)
    }
}
fn slack_json(body: &[u8]) -> Result<serde_json::Value> {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        if json.get("bridge_command").is_some() {
            return Err(Outcome::Malformed.into());
        }
        return Ok(json);
    }
    let mut fields = std::collections::BTreeMap::new();
    for (key, value) in url::form_urlencoded::parse(body) {
        if fields.len() >= 32
            || fields
                .insert(key.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(Outcome::Malformed.into());
        }
    }
    let field = |name: &str| {
        fields
            .get(name)
            .filter(|v| !v.is_empty())
            .ok_or(Error(Outcome::Malformed))
    };
    let command = field("command")?
        .strip_prefix('/')
        .ok_or(Error(Outcome::Malformed))?;
    let operation = Operation {
        name: command.into(),
        args: serde_json::json!({"text":fields.get("text").map(String::as_str).unwrap_or("")}),
    };
    operation.validate()?;
    let id = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(body));
    Ok(
        serde_json::json!({"team_id":field("team_id")?,"event_id":id,"event":{"user":field("user_id")?,"channel":field("channel_id")?,"ts":id,"text":""},"bridge_command":operation}),
    )
}
fn parse_message(platform: Platform, json: &serde_json::Value) -> Result<InboundMessage> {
    let (workspace, user, thread, text, operation) = match platform {
        Platform::Slack => (
            id_at(json, "/team_id")?,
            id_at(json, "/event/user")?,
            json.pointer("/event/thread_ts")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .unwrap_or(id_at(json, "/event/channel")?),
            json.pointer("/event/text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            json.get("bridge_command")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(malformed)?,
        ),
        Platform::Github => (
            text_at(json, "/repository/full_name")?.into(),
            id_at(json, "/comment/user/id")?,
            id_at(json, "/issue/number")?,
            json.pointer("/comment/body")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
            None,
        ),
        Platform::Discord => {
            let user = json
                .pointer("/member/user/id")
                .or_else(|| json.pointer("/user/id"))
                .and_then(|v| v.as_str())
                .ok_or(Error(Outcome::Malformed))?
                .to_owned();
            let op = json
                .pointer("/data/name")
                .and_then(|v| v.as_str())
                .map(|name| Operation {
                    name: name.into(),
                    args: json
                        .pointer("/data/options")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null),
                });
            (
                id_at(json, "/guild_id")?,
                user,
                id_at(json, "/channel_id")?,
                String::new(),
                op,
            )
        }
        Platform::Sms => (
            id_at(json, "/data/payload/messaging_profile_id")?,
            id_at(json, "/data/payload/from/phone_number")?,
            id_at(json, "/data/payload/from/phone_number")?,
            json.pointer("/data/payload/text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
            None,
        ),
        Platform::Teams => (
            id_at(json, "/channelData/tenant/id")?,
            id_at(json, "/from/id")?,
            id_at(json, "/conversation/id")?,
            json.get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
            json.get("value").map(|args| Operation {
                name: "teams.action".into(),
                args: args.clone(),
            }),
        ),
        _ => return Err(Outcome::CapabilityAbsent.into()),
    };
    let account = Account {
        platform,
        workspace,
        user,
    };
    account.validate()?;
    check_id(&thread)?;
    if text.len() > 32 * 1024 {
        return Err(Outcome::Malformed.into());
    }
    if let Some(op) = &operation {
        op.validate()?;
    }
    let files = json
        .pointer("/event/files")
        .or_else(|| json.get("attachments"))
        .and_then(|v| v.as_array());
    let mut attachment_urls = Vec::new();
    if let Some(files) = files {
        if files.len() > 16 {
            return Err(Outcome::Malformed.into());
        }
        for f in files {
            if let Some(url) = f
                .get("url_private_download")
                .or_else(|| f.get("contentUrl"))
                .and_then(|v| v.as_str())
            {
                rtk_net::Destination::parse(url).map_err(mapped)?;
                attachment_urls.push(url.to_owned());
            }
        }
    }
    Ok(InboundMessage {
        account,
        thread,
        text,
        operation,
        trust: Trust::BridgeAsserted,
        attachment_urls,
    })
}

#[cfg(feature = "teams")]
pub struct TeamsKeys {
    issuer: String,
    audience: String,
    keys: std::collections::BTreeMap<String, rsa::RsaPublicKey>,
}
#[cfg(feature = "teams")]
impl TeamsKeys {
    /// `jwks` must be fetched from the operator-pinned Bot Framework discovery origin via
    /// rtk-net. An arbitrary URL or a JWT's untrusted jku/x5u is never followed.
    pub fn from_published_keys(issuer: String, audience: String, jwks: &[u8]) -> Result<Self> {
        if jwks.len() > 64 * 1024 || issuer.is_empty() || audience.is_empty() {
            return Err(Outcome::Malformed.into());
        }
        let json: serde_json::Value = serde_json::from_slice(jwks).map_err(malformed)?;
        let items = json
            .get("keys")
            .and_then(|v| v.as_array())
            .ok_or(Error(Outcome::Malformed))?;
        if items.len() > 16 {
            return Err(Outcome::Malformed.into());
        }
        let mut keys = std::collections::BTreeMap::new();
        for k in items {
            if k.get("kty").and_then(|v| v.as_str()) != Some("RSA") {
                continue;
            }
            let decode = |name: &str| -> Result<Vec<u8>> {
                let encoded = k
                    .pointer(name)
                    .and_then(|v| v.as_str())
                    .filter(|s| s.len() <= 1400)
                    .ok_or(Error(Outcome::Malformed))?;
                data_encoding::BASE64URL_NOPAD
                    .decode(encoded.as_bytes())
                    .map_err(malformed)
            };
            let n = decode("/n")?;
            let e = decode("/e")?;
            if !(256..=1024).contains(&n.len()) || e.len() > 8 {
                return Err(Outcome::Malformed.into());
            }
            let key = rsa::RsaPublicKey::new(
                rsa::BigUint::from_bytes_be(&n),
                rsa::BigUint::from_bytes_be(&e),
            )
            .map_err(malformed)?;
            if keys.insert(text_at(k, "/kid")?.into(), key).is_some() {
                return Err(Outcome::Malformed.into());
            }
        }
        if keys.is_empty() {
            return Err(Outcome::SignatureInvalid.into());
        }
        Ok(Self {
            issuer,
            audience,
            keys,
        })
    }
    async fn verify(&self, authorization: &str, now: Timestamp, pool: &ComputePool) -> Result<()> {
        use rsa::signature::Verifier;
        let token = authorization
            .strip_prefix("Bearer ")
            .ok_or(Error(Outcome::SignatureInvalid))?;
        if token.len() > 16 * 1024 {
            return Err(Outcome::Malformed.into());
        }
        let pieces: Vec<_> = token.split('.').collect();
        if pieces.len() != 3 {
            return Err(Outcome::Malformed.into());
        }
        let decode = |v: &str| {
            data_encoding::BASE64URL_NOPAD
                .decode(v.as_bytes())
                .map_err(malformed)
        };
        let header: serde_json::Value =
            serde_json::from_slice(&decode(pieces[0])?).map_err(malformed)?;
        if header.get("alg").and_then(|v| v.as_str()) != Some("RS256") {
            return Err(Outcome::SignatureInvalid.into());
        }
        let key = self
            .keys
            .get(text_at(&header, "/kid")?)
            .ok_or(Error(Outcome::SignatureInvalid))?
            .clone();
        let signature =
            rsa::pkcs1v15::Signature::try_from(decode(pieces[2])?.as_slice()).map_err(malformed)?;
        let signed = format!("{}.{}", pieces[0], pieces[1]);
        pool.submit(move || {
            rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(key)
                .verify(signed.as_bytes(), &signature)
        })
        .map_err(mapped)?
        .await
        .map_err(mapped)?
        .map_err(|_| Error(Outcome::SignatureInvalid))?;
        let claims: serde_json::Value =
            serde_json::from_slice(&decode(pieces[1])?).map_err(malformed)?;
        let sec = now.as_millis() / 1000;
        if claims.get("iss").and_then(|v| v.as_str()) != Some(&self.issuer)
            || claims.get("aud").and_then(|v| v.as_str()) != Some(&self.audience)
            || claims
                .get("exp")
                .and_then(|v| v.as_u64())
                .is_none_or(|t| t <= sec)
            || claims
                .get("nbf")
                .and_then(|v| v.as_u64())
                .is_some_and(|t| t > sec)
        {
            return Err(Outcome::SignatureInvalid.into());
        }
        Ok(())
    }
}
