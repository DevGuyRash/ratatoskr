//! OIDC at the enrollment edge (PRD §4.2, §4.8). The organization signs the
//! provider settings and a single-use encryption key. Only the native client
//! contacts the provider. The authority receives just the ID token, sealed
//! past the broker. It retains neither the assertion nor a subject directory.
//! What it issues is an ordinary human ticket, still requiring WebAuthn.
use crate::{Error, Result, endpoint::EndpointRuntime, identity, ops::domain};
use data_encoding::{BASE64, BASE64URL_NOPAD as URL};
use rtk_crypto::{KeyClass, OsRng, Signature, StatementClass, X25519Public, X25519Secret};
use rtk_identity::TicketGrant;
use rtk_types::{DurationMs, HasOutcome, Outcome, Timestamp};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, num::NonZeroUsize};
use zeroize::Zeroizing;

mod browser;

const OFFER: StatementClass =
    StatementClass::new("ratatoskr.oidc.offer", KeyClass::IdentityAuthority);
const GRANT: StatementClass =
    StatementClass::new("ratatoskr.oidc.grant", KeyClass::IdentityAuthority);
const TOKEN: &[u8] = b"ratatoskr.oidc.id-token";
const WINDOW: DurationMs = DurationMs::from_secs(600);

fn rejected() -> Error {
    Error::refused(
        Outcome::NotAdmitted,
        "the organization could not verify this sign-in, or it has expired or was used. Start again with --oidc and check the organization's provider settings if this continues",
    )
}
fn unavailable() -> Error {
    Error::refused(
        Outcome::TargetUnavailable,
        "the sign-in provider or the organization is unavailable. Check the connection and try --oidc again",
    )
}
fn disabled() -> Error {
    Error::absent(
        "the organization has not configured sign-in. Ask its operator to check oidc.json or send you a human invitation",
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Provider {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    client_id: String,
    rs256: String,
}

impl Provider {
    fn read(runtime: &EndpointRuntime) -> Result<Self> {
        let file =
            std::fs::read(runtime.state_directory().join("oidc.json")).map_err(|_| disabled())?;
        let provider: Self = serde_json::from_slice(&file).map_err(|_| disabled())?;
        for url in [
            &provider.issuer,
            &provider.authorization_endpoint,
            &provider.token_endpoint,
        ] {
            if url.contains(['?', '#'])
                || url.len() > 2048
                || rtk_net::Destination::parse(url)
                    .map_err(|_| disabled())?
                    .protocol()
                    != rtk_net::Protocol::Https
            {
                return Err(disabled());
            }
        }
        if provider.client_id.is_empty()
            || provider.client_id.len() > 256
            || provider.rs256.len() > 2048
            || BASE64
                .decode(provider.rs256.as_bytes())
                .map_err(|_| disabled())?
                .is_empty()
        {
            return Err(disabled());
        }
        Ok(provider)
    }
}

#[derive(Serialize, Deserialize)]
struct Offer {
    provider: Provider,
    key: X25519Public,
    issued: Timestamp,
}

fn nonce(key: X25519Public, recipient: X25519Public) -> String {
    URL.encode(&rtk_crypto::sha256(
        &[key.to_bytes(), recipient.to_bytes()].concat(),
    ))
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "oidc", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Request {
    Start,
    Finish {
        key: X25519Public,
        recipient: X25519Public,
        sealed: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Signed<T> {
    value: T,
    signature: Signature,
}

impl<T: Serialize> Signed<T> {
    fn check(self, runtime: &EndpointRuntime, class: StatementClass) -> Result<T> {
        let anchor = &runtime.enrollment()?.anchor;
        let root = anchor.org_root().map_err(domain)?;
        let now = runtime.endpoint().now();
        if !anchor.authorities.iter().any(|cert| {
            cert.verify(&root, now).is_ok()
                && cert.key.verify(class, &self.value, &self.signature).is_ok()
        }) {
            return Err(rejected());
        }
        Ok(self.value)
    }
}

fn encode(value: &impl Serialize) -> Result<String> {
    Ok(BASE64.encode(&rtk_codec::to_vec(value).map_err(domain)?))
}
fn decode<T: DeserializeOwned + Serialize>(text: &str) -> Result<T> {
    if text.len() > 64 * 1024 {
        return Err(rejected());
    }
    rtk_codec::from_slice(&BASE64.decode(text.as_bytes()).map_err(|_| rejected())?)
        .map_err(|_| rejected())
}

struct Attempt {
    issued: Timestamp,
    secret: X25519Secret,
    settings: [u8; 32],
}

/// Owned by the one enrollment poller. Losing the process invalidates every
/// outstanding challenge, including any answer in transit.
#[derive(Default)]
pub(crate) struct Pending {
    keys: BTreeMap<[u8; 32], Attempt>,
    pool: Option<rtk_crypto::ComputePool>,
}

impl Pending {
    pub(crate) async fn answer(
        &mut self,
        runtime: &EndpointRuntime,
        request: Request,
    ) -> serde_json::Value {
        match self.handle(runtime, request).await {
            Ok(answer) => serde_json::json!({"answer":answer}),
            Err(error) => serde_json::json!({"outcome":error.outcome()}),
        }
    }

    async fn handle(&mut self, runtime: &EndpointRuntime, request: Request) -> Result<String> {
        let authority = identity::org_authority(runtime).await?;
        let provider = Provider::read(runtime)?;
        let settings = rtk_crypto::sha256(&rtk_codec::to_vec(&provider).map_err(domain)?);
        let now = runtime.endpoint().now();
        self.keys.retain(|_, attempt| {
            attempt.settings == settings && attempt.issued.saturating_add(WINDOW) > now
        });
        match request {
            Request::Start => {
                if self.keys.len() >= 256 {
                    return Err(unavailable());
                }
                let secret = X25519Secret::generate(&mut OsRng);
                let key = secret.public_key();
                let value = Offer {
                    provider,
                    key,
                    issued: now,
                };
                let signature = authority.sign(OFFER, &value).map_err(domain)?;
                self.keys.insert(
                    key.to_bytes(),
                    Attempt {
                        issued: now,
                        secret,
                        settings,
                    },
                );
                encode(&Signed { value, signature })
            }
            Request::Finish {
                key,
                recipient,
                sealed,
            } => {
                let Attempt { issued, secret, .. } =
                    self.keys.remove(&key.to_bytes()).ok_or_else(rejected)?;
                if self.pool.is_none() {
                    self.pool = Some(
                        rtk_crypto::ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::MIN)
                            .map_err(domain)?,
                    );
                }
                let pool = self.pool.as_ref().ok_or_else(unavailable)?;
                pool.submit(move || {
                    let token = rtk_crypto::hpke_open(
                        &secret,
                        TOKEN,
                        &recipient.to_bytes(),
                        &decode(&sealed)?,
                    )
                    .map_err(|_| rejected())?;
                    verify(&provider, &token, &nonce(key, recipient), issued, now)
                })
                .map_err(domain)?
                .await
                .map_err(domain)??;
                let grant = runtime
                    .endpoint()
                    .issue_enrollment_ticket(
                        recipient,
                        rtk_proto::PrincipalKind::Human,
                        rtk_types::KeyCustody::PrincipalHeld,
                        Some(WINDOW),
                    )
                    .await
                    .map_err(domain)?;
                let value = (key, recipient, grant);
                let signature = authority.sign(GRANT, &value).map_err(domain)?;
                encode(&Signed { value, signature })
            }
        }
    }
}

#[derive(Deserialize)]
struct Header<'a> {
    alg: &'a str,
    // No JOSE extensions in this profile. Even an explicit null is invalid.
    #[serde(default, deserialize_with = "reject_extension")]
    crit: (),
    #[serde(default, deserialize_with = "reject_extension")]
    b64: (),
}
fn reject_extension<'de, D: serde::Deserializer<'de>>(_: D) -> std::result::Result<(), D::Error> {
    Err(serde::de::Error::custom("unsupported JOSE extension"))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience<'a> {
    #[serde(borrow)]
    Single(&'a str),
    List(Vec<&'a str>),
}
#[derive(Deserialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    #[serde(borrow)]
    aud: Audience<'a>,
    azp: Option<&'a str>,
    nonce: &'a str,
    iat: u64,
    exp: u64,
    nbf: Option<u64>,
}

fn verify(
    provider: &Provider,
    jwt: &[u8],
    expected: &str,
    issued: Timestamp,
    now: Timestamp,
) -> Result<()> {
    let jwt = std::str::from_utf8(jwt).map_err(|_| rejected())?;
    let (input, signature) = jwt.rsplit_once('.').ok_or_else(rejected)?;
    let (header, payload) = input.split_once('.').ok_or_else(rejected)?;
    let decode = |part: &str| URL.decode(part.as_bytes()).map_err(|_| rejected());
    let header = decode(header)?;
    let Header {
        alg,
        crit: (),
        b64: (),
    } = serde_json::from_slice(&header).map_err(|_| rejected())?;
    if alg != "RS256" {
        return Err(rejected());
    }
    let key = BASE64
        .decode(provider.rs256.as_bytes())
        .map_err(|_| disabled())?;
    rtk_crypto::verify_oidc_rs256(&key, input.as_bytes(), &decode(signature)?)
        .map_err(|_| rejected())?;
    let payload = Zeroizing::new(decode(payload)?);
    let claims: Claims<'_> = serde_json::from_slice(&payload).map_err(|_| rejected())?;
    let audience = match claims.aud {
        Audience::Single(one) => one,
        Audience::List(list) if list.len() == 1 => list[0],
        _ => return Err(rejected()),
    };
    let seconds = now.as_millis() / 1000;
    if claims.iss != provider.issuer
        || audience != provider.client_id
        || claims.azp.is_some_and(|party| party != provider.client_id)
        || claims.sub.is_empty()
        || claims.sub.len() > 255
        || !claims.sub.is_ascii()
        || claims.nonce != expected
        || claims.exp <= seconds
        || claims.exp <= claims.iat
        || claims.nbf.is_some_and(|start| start > seconds)
        || claims.iat > seconds.saturating_add(60)
        || claims.iat.saturating_add(60) < issued.as_millis() / 1000
    {
        return Err(rejected());
    }
    Ok(())
}

async fn ask(runtime: &EndpointRuntime, request: Request) -> Result<String> {
    let reply = identity::ask_authority(runtime, &request)
        .await
        .map_err(|_| unavailable())?;
    if let Some(text) = reply["answer"].as_str() {
        return Ok(text.to_owned());
    }
    Err(
        match serde_json::from_value::<Outcome>(reply["outcome"].clone()) {
            Ok(Outcome::CapabilityAbsent) => disabled(),
            Ok(Outcome::NotAdmitted) => rejected(),
            _ => unavailable(),
        },
    )
}

fn offer(runtime: &EndpointRuntime, text: &str) -> Result<Offer> {
    let offer = decode::<Signed<Offer>>(text.trim())?.check(runtime, OFFER)?;
    if offer.issued.saturating_add(WINDOW) <= runtime.endpoint().now() {
        return Err(rejected());
    }
    Ok(offer)
}

pub(crate) async fn begin(runtime: &EndpointRuntime) -> Result<String> {
    let text = ask(runtime, Request::Start).await?;
    offer(runtime, &text)?;
    Ok(text)
}

type Grant = Signed<(X25519Public, X25519Public, TicketGrant)>;
const SAVED: &str = "oidc-grant";

pub(crate) fn forget(state: &std::path::Path) {
    let _ = std::fs::remove_file(state.join(SAVED));
}

/// Only a sealed ticket survives interruption. In particular, a lost admission
/// reply can be recovered with the same confirmed presentation.
pub(crate) async fn sign_in(
    runtime: &EndpointRuntime,
    handover: Option<&str>,
    secret: &X25519Secret,
) -> Result<Zeroizing<String>> {
    let recipient = secret.public_key();
    let file = runtime.state_directory().join(SAVED);
    let open = |grant| {
        rtk_sdk::TicketHandoff::open(grant, secret)
            .map_err(domain)?
            .to_text()
            .map_err(domain)
    };
    if let Ok(text) = std::fs::read_to_string(&file) {
        let (_, target, grant) = decode::<Grant>(&text)?.check(runtime, GRANT)?;
        if target == recipient && grant.ticket.expiry > runtime.endpoint().now() {
            println!("Resuming the enrollment you signed in for earlier.");
            return open(grant);
        }
    }
    let text = match handover {
        Some(text) => text.to_owned(),
        None => ask(runtime, Request::Start).await?,
    };
    let Offer { provider, key, .. } = offer(runtime, &text)?;
    let sealed = browser::authenticate(runtime, &provider, key, recipient).await?;
    let text = ask(
        runtime,
        Request::Finish {
            key,
            recipient,
            sealed,
        },
    )
    .await?;
    let (challenge, target, grant) = decode::<Grant>(&text)?.check(runtime, GRANT)?;
    if (challenge, target) != (key, recipient) {
        return Err(rejected());
    }
    let invitation = open(grant)?;
    let mut temp = tempfile::NamedTempFile::new_in(runtime.state_directory())?;
    std::io::Write::write_all(&mut temp, text.as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist(file).map_err(|e| e.error)?;
    Ok(invitation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn arbitrary_untrusted_headers_cannot_authorize(header in proptest::collection::vec(any::<u8>(),0..2048)) {
            let jwt = format!("{}.e30.",URL.encode(&header));
            let provider = Provider {
                issuer:"https://issuer.invalid".into(),authorization_endpoint:String::new(),
                token_endpoint:String::new(),client_id:"members".into(),rs256:String::new(),
            };
            let now = Timestamp::from_millis(1000);
            prop_assert!(verify(&provider,jwt.as_bytes(),"nonce",now,now).is_err());
        }
    }
}
