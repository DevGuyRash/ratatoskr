//! Who vouches for a message that came from outside (PRD §17.3 "Who can forge each ingest mode",
//! §17.6 inbound flow, §20).
//!
//! The words of an `external` message are data, and so is what they say of themselves. What a
//! reader is told depends on who sealed it: a bridge's account of a platform user counts only from
//! a bridge the space was told of and approved, and a webhook's provenance only from the member
//! that declared the webhook. The same bytes from anyone else are that member's own claim.
use rtk_proto::{ExternalPayload, TrustFloor};
use rtk_types::{MessageRef, PrincipalId, RegistrationId, SpaceId, Timestamp};
use rtk_webhooks::ingest::{Forgeability, Provenance, Sealed, Sender};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, Endpoint};
use crate::error::Result;
use crate::space::SpaceRecord;

/// How a bridge knows who said something, as it seals it beside the words.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trust {
    BridgeAsserted,
    /// The platform account is linked to a principal (§17.6 "Identity mapping").
    Linked {
        principal: PrincipalId,
        via: String,
        on_behalf_of: PrincipalId,
    },
    /// The member's own signature covers the words, checked by the bridge (§4.11).
    MemberVerified {
        principal: PrincipalId,
    },
}
/// Why a valid signature of a member's key did not make a mail that member's words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureRefusal {
    /// It carries no signed time, so nothing says it is not a replay.
    Undated,
    /// Its signed time is outside [`rtk_types::defaults::MAIL_SIGNATURE_WINDOW`].
    OutsideWindow,
    /// What it signed names other recipients than this bridge.
    OtherRecipients,
}
impl SignatureRefusal {
    fn statement(self) -> String {
        match self {
            Self::Undated => "it does not say when it was made".into(),
            Self::OutsideWindow => format!(
                "it was not made in the {} days before the mail arrived",
                rtk_types::defaults::MAIL_SIGNATURE_WINDOW.as_millis()
                    / rtk_types::DurationMs::from_days(1).as_millis()
            ),
            Self::OtherRecipients => "the mail it covers was addressed to someone else".into(),
        }
    }
}

/// What a bridge seals of one message, as far as a reader needs it.
#[derive(Deserialize)]
struct Said {
    account: Account,
    text: String,
    trust: Trust,
    #[serde(default)]
    refused_signature: Option<SignatureRefusal>,
    #[serde(default)]
    recipients_unsigned: bool,
}
#[derive(Deserialize)]
struct Account {
    user: String,
}

/// Who vouches for an external message, as far as its reader can tell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "kebab-case")]
pub enum Voucher {
    /// An attached bridge says a platform user said it.
    Bridge {
        user: String,
        /// Why a member's signature on it was not accepted, where there was one.
        refused_signature: Option<SignatureRefusal>,
    },
    /// An attached bridge says so of an account linked to `principal`.
    LinkedAccount {
        principal: PrincipalId,
        user: String,
    },
    /// An attached bridge checked `principal`'s own signature over the words.
    MemberSignature {
        principal: PrincipalId,
        /// The signature names this bridge as a recipient. Most mail clients sign no recipient,
        /// and then it proves who wrote the mail and not for whom.
        addressed: bool,
    },
    /// The member that declared this ingest webhook, or its host.
    Webhook {
        host: bool,
        forgeability: Forgeability,
    },
    /// Whoever held a drop box's link.
    Deposit,
    /// Nobody but the member that sealed it, whatever it says of itself.
    Sender,
    /// A copy of a message, which carries no evidence of who sealed the original.
    Copy,
}

/// An external message as a reader is shown it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct External {
    /// What was said, without the wrapper it was sealed in.
    pub body: Vec<u8>,
    pub source: String,
    pub voucher: Voucher,
}
impl External {
    /// The voucher in words. What someone outside chose, such as a user's name on a platform, is
    /// quoted and escaped, so that it cannot add to them.
    pub fn statement(&self) -> String {
        let source = &self.source;
        match &self.voucher {
            Voucher::Bridge {
                user,
                refused_signature,
            } => {
                let mut text = format!("asserted by its bridge: {user:?} on {source:?}");
                if let Some(refusal) = refused_signature {
                    text.push_str(&format!(
                        "; a member's signature on it was not accepted, because {}",
                        refusal.statement()
                    ));
                }
                text
            }
            Voucher::LinkedAccount { principal, user } => {
                format!("{principal} via bridge: linked account {user:?} on {source:?}")
            }
            Voucher::MemberSignature {
                principal,
                addressed,
            } => format!(
                "member-verified: signed by {principal}, as its bridge checked, on {source:?}{}",
                if *addressed {
                    ""
                } else {
                    "; the signature does not say for whom, so anyone who received this mail could have sent it here"
                }
            ),
            Voucher::Webhook { host, forgeability } => format!(
                "{}; {}",
                if *host {
                    "verified by the host, not by a member"
                } else {
                    "verified by a member"
                },
                forgeability.statement()
            ),
            Voucher::Deposit => {
                "left in a drop box by whoever held its link, not by a member".into()
            }
            Voucher::Sender => {
                "asserted by the member that brought it in, not by its author".into()
            }
            Voucher::Copy => {
                "from outside the space; this copy does not show who vouched for it".into()
            }
        }
    }
}

/// `payload` without its wrapper, and what it says of itself, which is nobody's word yet.
fn claimed(payload: &ExternalPayload) -> (Vec<u8>, Voucher) {
    let source = &payload.source;
    if Sender::registration(source).is_some()
        && let Ok(sealed) = Sealed::open(&payload.content)
    {
        let voucher = Voucher::Webhook {
            host: sealed.provenance == Provenance::HostAsserted,
            forgeability: sealed.forgeability,
        };
        return (sealed.body, voucher);
    }
    // A deposit's bytes are its depositor's (§13.5), so an author named in them is no bridge's
    // word.
    if rtk_links::dropbox::deposited(source) {
        return (payload.content.clone(), Voucher::Deposit);
    }
    if let Ok(said) = serde_json::from_slice::<Said>(&payload.content) {
        let user = said.account.user;
        let voucher = match said.trust {
            Trust::BridgeAsserted => Voucher::Bridge {
                user,
                refused_signature: said.refused_signature,
            },
            Trust::Linked { principal, .. } => Voucher::LinkedAccount { principal, user },
            Trust::MemberVerified { principal } => Voucher::MemberSignature {
                principal,
                addressed: !said.recipients_unsigned,
            },
        };
        return (said.text.into_bytes(), voucher);
    }
    (payload.content.clone(), Voucher::Sender)
}

/// An external message this endpoint holds: `message`, sealed by `author` and sequenced `at`.
pub(crate) fn read(
    ctx: &Ctx<'_>,
    message: MessageRef,
    author: PrincipalId,
    at: Timestamp,
    payload: &ExternalPayload,
) -> Result<External> {
    let (body, voucher) = claimed(payload);
    let backed = backed(ctx, message, author, at, payload, &voucher)?;
    Ok(External {
        body,
        source: payload.source.clone(),
        voucher: if backed { voucher } else { Voucher::Sender },
    })
}

/// Whether `payload` says that a bridge knows who said it. Only its reader can tell whether the
/// member that sealed it is that bridge ([`floor`]).
pub(crate) fn names_bridge(payload: &ExternalPayload) -> bool {
    matches!(
        claimed(payload).1,
        Voucher::Bridge { .. } | Voucher::LinkedAccount { .. } | Voucher::MemberSignature { .. }
    )
}

/// Whether what `payload` says may wake whom it mentions. What came through a bridge carries no
/// more than a guest may (§13.5, §17.6), unless the space lets linked accounts wake and the linked
/// principal may do so itself.
pub(crate) fn may_wake(
    policy: &crate::SpacePolicy,
    payload: &ExternalPayload,
    at: Timestamp,
) -> bool {
    const WAKE: &str = "wake:normal";
    match claimed(payload).1 {
        Voucher::LinkedAccount { principal, .. } => {
            policy
                .linked_ceiling
                .iter()
                .any(|right| right.as_str() == WAKE)
                && policy.holds_at(principal, WAKE, at)
        }
        Voucher::Bridge { .. } | Voucher::MemberSignature { .. } => false,
        _ => true,
    }
}

/// The provenance `body` has for this reader (PRD §14.8). What a bridge says of a platform user is
/// one step above `external` (§17.6), and only from a bridge the space approved.
pub(crate) fn floor(
    ctx: &Ctx<'_>,
    message: MessageRef,
    author: PrincipalId,
    at: Timestamp,
    body: &rtk_proto::SealedBody,
) -> Result<TrustFloor> {
    let stated = body.lineage.trust_floor;
    let rtk_proto::Payload::External(payload) = &body.payload else {
        return Ok(stated);
    };
    if stated == TrustFloor::External
        || !backed(ctx, message, author, at, payload, &claimed(payload).1)?
    {
        return Ok(TrustFloor::External);
    }
    Ok(stated)
}

fn backed(
    ctx: &Ctx<'_>,
    message: MessageRef,
    author: PrincipalId,
    at: Timestamp,
    payload: &ExternalPayload,
    voucher: &Voucher,
) -> Result<bool> {
    Ok(match voucher {
        Voucher::Webhook { .. } => match Sender::registration(&payload.source) {
            Some(registration) => {
                ctx.tx
                    .get::<PrincipalId>(INGEST, &ingest_key(message.space, registration))?
                    == Some(author)
            }
            None => false,
        },
        Voucher::Bridge { .. }
        | Voucher::LinkedAccount { .. }
        | Voucher::MemberSignature { .. } => {
            let platform = payload
                .source
                .split_once('/')
                .map_or(payload.source.as_str(), |(platform, _)| platform);
            crate::bridge_approval::is_bridge(ctx, message, author, platform, at)?
        }
        Voucher::Deposit | Voucher::Sender | Voucher::Copy => true,
    })
}

/// A copy of an external message outside the space it was sealed in, such as a link's snapshot.
pub fn copied(payload: &ExternalPayload) -> External {
    let (body, voucher) = claimed(payload);
    External {
        body,
        source: payload.source.clone(),
        voucher: match voucher {
            Voucher::Deposit => Voucher::Deposit,
            _ => Voucher::Copy,
        },
    }
}

impl Endpoint {
    /// Who vouches for the external message `message`, sealed by `author` and sequenced `at`, and
    /// what it says. Call [`crate::BrokerClient::confirm_bridge_messages`] after receiving
    /// messages to check new bridge claims. Unchecked claims name only the member.
    pub async fn external(
        &self,
        message: MessageRef,
        author: PrincipalId,
        at: Timestamp,
        payload: ExternalPayload,
    ) -> Result<External> {
        self.run(move |ctx| read(ctx, message, author, at, &payload))
            .await
    }
}

/// The control message that tells a space of a webhook.
pub(crate) const INGEST_DECLARED_CONTROL: &str = "webhook-declared";
/// Who declared each ingest webhook of a space.
const INGEST: &str = "ingest-declared";
fn ingest_key(space: SpaceId, registration: RegistrationId) -> Vec<u8> {
    [space.as_bytes().as_slice(), registration.as_bytes()].concat()
}
/// Keep who declared an ingest webhook. The first declaration of a registration stands.
pub(crate) fn record_ingest(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    device: rtk_types::DeviceId,
    body: &[u8],
) -> Result<()> {
    use rtk_webhooks::registration::Kind;
    let Ok(declared) = rtk_codec::from_slice::<rtk_webhooks::records::Declared>(body) else {
        return Ok(());
    };
    let config = declared.registration;
    if config.kind == Kind::Egress
        && config.device == device
        && config.registrant == sender
        && config.space == record.space
    {
        return crate::registrations::webhook(ctx, &config);
    }
    let key = ingest_key(record.space, config.id);
    if config.kind != Kind::Ingest
        || config.registrant != sender
        || config.space != record.space
        || !record
            .policy
            .holds_at(sender, Kind::Ingest.right(), ctx.now)
        || ctx.tx.exists(INGEST, &key)?
    {
        return Ok(());
    }
    ctx.tx.put(INGEST, &key, &sender)
}
