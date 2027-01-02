//! The I-1 inbound path of the platforms that offer no outbound connection (PRD §17.3 I-1, §17.6
//! platform table, §25 E3 and E4): GitHub's webhooks, an SMS provider's and the Bot Framework's. A
//! deployment that cannot hold Slack's Socket Mode or Discord's Gateway open uses their HTTP mode
//! here too (§25 E4).
//!
//! The platform calls an HTTPS endpoint of the bridge's own process. Each delivery is
//! authenticated here, under the platform's own scheme, before anything about it is kept; the
//! provider's secret stays with the custodian, which answers only whether a signature is valid.
//! An authentic event is stored before the platform is answered, within the acknowledgment
//! deadline of §25 C1, and the bridge's rounds seal it later. A delivery that could not be stored
//! is answered so that the platform sends it again, and a repeated one ends in the same receipt.
use crate::bridge::Bridge;
use crate::inbound::{Inbound, InboundSource};
use crate::ingest::{Delivered, StoredEvent, VerifiedEvent, Verifier};
use crate::registration::Registration;
use crate::store::{BridgeStore, get, key, put, scan_after};
use crate::transport::{BoundUseAuthorizer, CustodianPlatform, Gate};
use crate::{Error, Result};
use rtk_crypto::ComputePool;
use rtk_custodian::adapter::platform::Request;
use rtk_env::log::{Step, note};
use rtk_types::{Outcome, SecretHandleId};
use rtk_webhooks::signing::{MacAdapter, MacInput};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Events held between acceptance and sealing. A platform is asked to retry past it.
const PENDING: u64 = 1024;
/// Events one read of the inbox returns.
const PAGE: usize = 16;

/// How a platform's deliveries are authenticated.
pub enum Check<A, G> {
    /// The delivery's own signature or bearer token decides.
    Signed(Verifier),
    /// Twilio signs with its account's auth token and no time, so the message is also read back
    /// from its API. `verify` and `read` are uses of that one credential.
    Twilio {
        verify: CustodianPlatform<A, G>,
        read: Arc<CustodianPlatform<A, G>>,
        credential: SecretHandleId,
        /// The exact URL configured at the provider, which its signature covers.
        url: String,
    },
}

/// What the platform is told about its delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Stored, or authentic and nothing to take in. The platform does not retry.
    Accepted,
    /// Stored, and whoever pressed a card's button is told what becomes of it.
    Proposed,
    /// The platform asked something of the address itself, and takes these words for the answer.
    Reply(serde_json::Value),
    /// Not authentic, or not in the platform's grammar.
    Refused(Outcome),
    /// Authentic or not yet decided, and not stored: the platform should send it again.
    Retry(Outcome),
}

/// Takes one platform's deliveries for one bridge.
pub struct Receiver<T, A, G, M> {
    pub bridge: Arc<Bridge<T>>,
    pub check: Check<A, G>,
    pub mac: M,
    pub pool: Arc<ComputePool>,
}

impl<T, A: BoundUseAuthorizer, G: Gate, M: MacAdapter> Receiver<T, A, G, M> {
    /// Authenticate one delivery, store what it says and answer it.
    pub async fn receive(&self, headers: &http::HeaderMap, body: Zeroizing<Vec<u8>>) -> Answer {
        let deadline =
            std::time::Duration::from_millis(rtk_types::defaults::INGEST_ACK_DEADLINE.as_millis());
        match tokio::time::timeout(deadline, self.take(headers, body)).await {
            Ok(Ok(asked)) => asked,
            Ok(Err(Error(outcome))) => match outcome {
                Outcome::Malformed
                | Outcome::SignatureInvalid
                | Outcome::PolicyDenied
                | Outcome::PolicyInputStale
                | Outcome::TargetMismatch
                | Outcome::BoundViolated { .. } => Answer::Refused(outcome),
                // The custodian, the platform's keys or the store could not decide now.
                outcome => Answer::Retry(outcome),
            },
            Err(_) => Answer::Retry(Outcome::TimedOut),
        }
    }

    async fn take(&self, headers: &http::HeaderMap, body: Zeroizing<Vec<u8>>) -> Result<Answer> {
        // Before an attachment is ready there is nowhere for an event to go, and nothing about
        // it is kept; the platform is asked to try again.
        let serving = self.bridge.serving_registrations().await?;
        let proves = matches!(&self.check, Check::Signed(verifier) if verifier.proves_itself());
        if serving.is_empty() && !proves {
            return Err(Outcome::TargetUnavailable.into());
        }
        let provision = &self.bridge.provision;
        let source = format!(
            "{}/{}",
            provision.platform.name(),
            provision.local.namespace
        );
        let now = self.bridge.clock.now();
        let delivered = match &self.check {
            Check::Signed(verifier) => {
                verifier
                    .judge(&source, headers, body, now, &self.mac, &self.pool)
                    .await?
            }
            #[cfg(feature = "sms")]
            Check::Twilio {
                verify,
                read,
                credential,
                url,
            } => {
                let signature = headers
                    .get("x-twilio-signature")
                    .filter(|_| headers.get_all("x-twilio-signature").iter().count() == 1)
                    .and_then(|value| value.to_str().ok())
                    .ok_or(Error(Outcome::SignatureInvalid))?;
                let form = String::from_utf8(body.to_vec()).map_err(crate::error::malformed)?;
                Delivered::Event(
                    read.verify_twilio(
                        verify,
                        *credential,
                        &source,
                        url.clone(),
                        form,
                        signature.to_owned(),
                        now,
                    )
                    .await?,
                )
            }
            #[cfg(not(feature = "sms"))]
            Check::Twilio { .. } => return Err(Outcome::CapabilityAbsent.into()),
        };
        let event = match delivered {
            Delivered::Event(event) => event,
            Delivered::Ignored(outcome) => {
                note!(
                    Debug,
                    Step::Bridge,
                    "authentic platform delivery acknowledged and not taken in",
                    outcome
                );
                return Ok(Answer::Accepted);
            }
            Delivered::Answer(words) => return Ok(Answer::Reply(words)),
        };
        if serving.is_empty() {
            return Err(Outcome::TargetUnavailable.into());
        }
        // The hook reports the whole repository or bot: what was said in a conversation this
        // bridge does not serve is acknowledged and never stored.
        let message = match event.message() {
            Ok(message) => message,
            // An edit or somebody joining: a platform stops calling an address that refuses those.
            Err(Error(outcome)) if proves => {
                note!(
                    Debug,
                    Step::Bridge,
                    "authentic platform delivery holds no message; acknowledged",
                    outcome
                );
                return Ok(Answer::Accepted);
            }
            Err(error) => return Err(error),
        };
        let start = message
            .operation
            .as_ref()
            .is_some_and(|operation| crate::start::asks_the_bridge(&operation.name));
        if !start
            && !serving
                .iter()
                .any(|registration| message.addressed_to(registration.config()))
        {
            // What Slack's and Discord's people are told holds for any conversation.
            return Ok(if proves && event.awaits_answer() {
                Answer::Proposed
            } else {
                Answer::Accepted
            });
        }
        if !start {
            self.bridge.route(&event, &message, Some(serving)).await?;
        }
        let waits = event.awaits_answer();
        store_event(&self.bridge.store, source, event).await?;
        Ok(if waits {
            Answer::Proposed
        } else {
            Answer::Accepted
        })
    }
}

fn prefix(source: &str) -> Vec<u8> {
    // A digest keeps the prefix fixed in width, so one source's queue never overlaps another's.
    [
        b"rtk-bridges:inbox:".as_slice(),
        &rtk_crypto::sha256(source.as_bytes()),
    ]
    .concat()
}

/// Append `event` once: a repeat of one still waiting is already stored.
async fn store_event(store: &BridgeStore, source: String, event: VerifiedEvent) -> Result<()> {
    let waiting = key("inbox-waiting", &(&source, event.event_id()))?;
    let head = key("inbox-next", &source)?;
    let count = key("inbox-count", &source)?;
    let prefix = prefix(&source);
    let stored = StoredEvent::from(event);
    store
        .transaction(move |tx| {
            if get::<bool>(tx, &waiting)?.is_some() {
                return Ok(());
            }
            let held: u64 = get(tx, &count)?.unwrap_or(0);
            if held >= PENDING {
                return Err(Outcome::Overloaded.into());
            }
            let next: u64 = get(tx, &head)?.unwrap_or(0);
            put(
                tx,
                &[prefix, next.to_be_bytes().to_vec()].concat(),
                &(&waiting, &stored),
            )?;
            put(tx, &head, &(next + 1))?;
            put(tx, &count, &(held + 1))?;
            put(tx, &waiting, &true)
        })
        .await
}

/// The events a [`Receiver`] stored, in the order they were accepted.
pub struct Inbox {
    pub store: BridgeStore,
}
impl InboundSource for Inbox {
    type Ack = Vec<u8>;
    async fn next(&self, registration: &Registration) -> Result<Vec<(Result<Inbound>, Self::Ack)>> {
        let prefix = prefix(&crate::inbound::source_of(registration));
        let events = self
            .store
            .transaction(move |tx| scan_after::<(Vec<u8>, StoredEvent)>(tx, &prefix, None, PAGE))
            .await?;
        Ok(events
            .into_iter()
            .map(|(key, (_, event))| (Ok(Inbound::Event(event.into())), key))
            .collect())
    }
    async fn commit(&self, registration: &Registration, acks: Vec<Self::Ack>) -> Result<()> {
        let count = key("inbox-count", &crate::inbound::source_of(registration))?;
        self.store
            .transaction(move |tx| {
                for key in acks {
                    let Some((waiting, _)) = get::<(Vec<u8>, StoredEvent)>(tx, &key)? else {
                        continue;
                    };
                    let held: u64 = get(tx, &count)?.unwrap_or(0);
                    put(tx, &count, &held.saturating_sub(1))?;
                    for gone in [key, waiting] {
                        tx.execute("DELETE FROM endpoint_kv WHERE key=?1", [gone])
                            .map_err(|_| Error(Outcome::Failed))?;
                    }
                }
                Ok(())
            })
            .await
    }
}

/// Judges the signature of GitHub's webhook, or of a request of Slack's HTTP mode, through the
/// custodian that holds the secret.
pub struct SignatureSecret<A, G>(pub CustodianPlatform<A, G>);
impl<A: BoundUseAuthorizer, G: Gate> MacAdapter for SignatureSecret<A, G> {
    async fn sign_webhook(
        &self,
        _: SecretHandleId,
        _: &str,
        _: &str,
        _: &[u8],
    ) -> rtk_webhooks::Result<[u8; 32]> {
        Err(rtk_webhooks::Error::new(
            Outcome::CapabilityAbsent,
            "a bridge signs no webhook",
        ))
    }
    async fn verify(
        &self,
        handle: SecretHandleId,
        input: MacInput<'_>,
        tag: &[u8],
    ) -> rtk_webhooks::Result<bool> {
        let tag = data_encoding::HEXLOWER.encode(tag);
        let verdict = async {
            let request = match input {
                MacInput::Slack { timestamp, body } => Request::VerifySlack {
                    timestamp: timestamp.to_owned(),
                    signature: format!("v0={tag}"),
                    body: body.to_vec(),
                },
                MacInput::Body { body }
                    if body.len() > rtk_custodian::adapter::platform::MAX_FILE =>
                {
                    Request::VerifyStagedGithub {
                        signature: format!("sha256={tag}"),
                        body: self.0.stage(body).await?,
                    }
                }
                MacInput::Body { body } => Request::VerifyGithub {
                    signature: format!("sha256={tag}"),
                    body: body.to_vec(),
                },
                MacInput::Standard { .. } | MacInput::Stripe { .. } => {
                    return Err(Outcome::CapabilityAbsent.into());
                }
            };
            self.0.verdict(handle, request).await
        };
        verdict
            .await
            // A refusal by the custodian decides nothing about the signature.
            .map_err(|error| {
                note!(
                    Warn,
                    Step::Custodian,
                    "no signature verdict from the custodian for a platform delivery",
                    outcome = error.0
                );
                rtk_webhooks::Error::new(
                    match error.0 {
                        Outcome::Malformed => Outcome::Malformed,
                        Outcome::CapabilityAbsent => Outcome::CapabilityAbsent,
                        _ => Outcome::TargetUnavailable,
                    },
                    "custodian signature verdict",
                )
            })
    }
}
