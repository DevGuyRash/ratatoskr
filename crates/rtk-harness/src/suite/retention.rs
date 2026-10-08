//! Signed burn feeds and endpoint quote state, including persisted redactions after restart.
use super::{Results, check, d, p, refused, request, space};
use crate::Error;
use rtk_crypto::{
    ContentCommitment, FrankingKey, FrankingTag, KeyClass, SeededRng, SigningKey, VerifyingKey,
};
use rtk_proto::*;
use rtk_retention::{
    copy::RecipientCopy,
    derivatives::*,
    feed::*,
    integrity::*,
    policy::{Ceiling, Envelope},
};
use rtk_types::*;
use std::collections::{BTreeMap, BTreeSet};

struct Message {
    body: SealedBody,
    header: SignedHeader,
    annotation: SignedAnnotation,
    broker: SigningKey,
    broker_key: VerifyingKey,
    recipient: SigningKey,
    devices: DeviceRoster,
    envelope: Envelope,
    endpoints: BTreeSet<DeviceId>,
    burners: BTreeSet<PrincipalId>,
    receipts: Vec<Signed<Receipt>>,
}
impl Message {
    fn new(rng: &mut SeededRng, now: Timestamp, trigger: BurnTrigger) -> Result<Self, Error> {
        let sender = SigningKey::generate(rng, KeyClass::Device);
        let recipient = SigningKey::generate(rng, KeyClass::Device);
        let broker = SigningKey::generate(rng, KeyClass::Broker);
        let body = SealedBody::new(
            Payload::Text(TextPayload {
                text: "the verified source excerpt".into(),
                supersedes: None,
            }),
            FrankingKey::generate(rng),
        );
        let envelope = Envelope::new(
            DurationMs::ZERO,
            Ceiling::Finite(DurationMs::from_days(1)),
            true,
            Generation(1),
        )?;
        let mut h = PublicHeader {
            space: space(),
            thread: ThreadId::from_bytes([2; 16]),
            sender_device: d(1),
            kind: Kind::Text,
            op_class: OpClass::Inform,
            request_id: request(),
            parent_request: None,
            ancestry_digest: AncestryDigest::root(&space(), &request()),
            hop_count: 0,
            claimed_state_change: None,
            claim_generation: Generation(1),
            size_bucket: SizeBucket(1),
            audience: Audience::ThreadSubscribers,
            wake_requested: WakeLevel::None,
            wake_targets: BTreeSet::new(),
            budget_claim: None,
            burn_class: HeaderBurnClass {
                triggers: BurnClass::new([trigger]),
                hide_until_floor: false,
            },
            retention_class: envelope.retention.clone(),
            effect_class: None,
            idempotency_key: IdempotencyKey([3; 16]),
            content_commitment: ContentCommitment([0; 32]),
            policy_generation: Generation(1),
            capability_ref: None,
            prev_link: ChainLink::GENESIS,
        };
        h.content_commitment =
            rtk_crypto::commit(&body.franking_key, &h.commitment_input()?, &body.encode()?);
        let header = Signed::sign(h, &sender)?;
        let annotation = Signed::sign(
            DeliveryAnnotation {
                space: space(),
                seq: Seq(1),
                generation: Generation(1),
                delivered_at: now,
                wake_granted: WakeLevel::None,
                header_digest: header.digest()?,
                epoch: 1,
                franking_tag: FrankingTag([0; 32]),
            },
            &broker,
        )?;
        let devices = BTreeMap::from([
            (
                d(1),
                DeviceAuthority {
                    principal: p(1),
                    key: sender.verifying_key(),
                },
            ),
            (
                d(2),
                DeviceAuthority {
                    principal: p(2),
                    key: recipient.verifying_key(),
                },
            ),
        ]);
        Ok(Self {
            body,
            header,
            annotation,
            broker_key: broker.verifying_key(),
            broker,
            recipient,
            devices,
            envelope,
            endpoints: BTreeSet::from([d(2)]),
            burners: BTreeSet::from([p(1)]),
            receipts: vec![],
        })
    }
    fn message(&self) -> SequencedHeader<'_> {
        SequencedHeader {
            header: &self.header,
            annotation: &self.annotation,
        }
    }
    fn context(&self) -> BurnVerification<'_> {
        BurnVerification {
            broker_key: &self.broker_key,
            devices: &self.devices,
            annotation: &self.annotation,
            envelope: &self.envelope,
            effective_burn: &self.header.statement.burn_class,
            recipient_endpoints: &self.endpoints,
            receipts: &self.receipts,
            authorized_burners: &self.burners,
            own_copy_principal: None,
            secret_body: None,
            request_closure: None,
            state_messages: &[],
            authorized_space_close: None,
        }
    }
    fn tombstone(
        &self,
        authorization: BurnAuthorization,
        at: Timestamp,
    ) -> Result<Signed<Tombstone>, Error> {
        Ok(Signed::sign(
            Tombstone {
                seq: Seq(1),
                signed_header: self.header.clone(),
                burn_authorization: authorization,
                time: at,
            },
            &self.broker,
        )?)
    }
    fn synchronize(&self, feed: &mut BurnFeed, at: Timestamp) -> Result<(), Error> {
        let h = feed.journal_head();
        feed.finish_sync(
            &Signed::sign(
                BurnFeedHead {
                    space: space(),
                    journal: FeedHead {
                        position: h.position,
                        hash: h.hash.0,
                    },
                    through: Seq(10),
                    at,
                },
                &self.broker,
            )?,
            &self.broker_key,
            at,
        )?;
        Ok(())
    }
}

pub(super) fn run(results: &mut Results, rng: &mut SeededRng, now: Timestamp) -> Result<(), Error> {
    let at = now.saturating_add(DurationMs::from_secs(1));
    let f = Message::new(rng, now, BurnTrigger::AtTime { at })?;
    let mut feed = BurnFeed::new(space());
    f.synchronize(&mut feed, now)?;
    let target = SourceClass::verify(f.message(), &f.devices, &f.broker_key)?;
    let (burn, retention) = inherit(std::slice::from_ref(&target), now)?;
    let reply = SourceClass {
        source: MessageRef {
            seq: Seq(10),
            ..target.source
        },
        sequenced_at: now,
        burn: HeaderBurnClass {
            triggers: burn,
            hide_until_floor: false,
        },
        retention,
    };
    let excerpt = Excerpt::Text("verified source".into());
    let quote = Quote {
        excerpt_digest: excerpt_digest(&excerpt)?,
        excerpt,
    };
    let mut managed = ManagedQuotes::default();
    managed.track(reply.source, target.source, &quote)?;
    let render = |feed: &BurnFeed,
                  managed: &ManagedQuotes,
                  q: &Quote,
                  held: bool,
                  reference: MessageRef,
                  time| {
        render_quote(
            QuoteContext {
                reply: &reply,
                target: reference,
                quote: Some(q),
                held: held.then_some(HeldTarget {
                    message: f.message(),
                    body: &f.body,
                    local_copy: None,
                }),
                feed,
                managed,
                max_staleness: defaults::BURN_SYNC_MAX_STALENESS,
                devices: &f.devices,
                broker_key: &f.broker_key,
            },
            time,
        )
    };
    let live =
        render(&feed, &managed, &quote, true, target.source, now)? == QuoteRendering::Verified;
    let unverified =
        render(&feed, &managed, &quote, false, target.source, now)? == QuoteRendering::Unverified;
    let forged_excerpt = Excerpt::Text("forged text absent from the source".into());
    let forged_quote = Quote {
        excerpt_digest: excerpt_digest(&forged_excerpt)?,
        excerpt: forged_excerpt,
    };
    let bad_quote = refused(
        render(&feed, &managed, &forged_quote, true, target.source, now),
        Outcome::QuoteNotInTarget,
    );
    let changed_target = MessageRef {
        header_digest: HeaderDigest::from_bytes([99; 32]),
        ..target.source
    };
    let mismatch = render(&feed, &managed, &quote, true, changed_target, now)?
        == QuoteRendering::Hidden(Outcome::TargetMismatch);
    results.insert(
        "H-RPL-4",
        vec![
            check(
                "verified and unverified quotes keep distinct trust",
                live && unverified,
            ),
            check(
                "forged excerpt and target mismatch rejected",
                bad_quote && mismatch,
            ),
        ],
    );
    let stale_at = now
        .saturating_add(defaults::BURN_SYNC_MAX_STALENESS)
        .saturating_add(DurationMs::from_millis(1));
    let hidden = render(&feed, &managed, &quote, false, target.source, stale_at)?
        == QuoteRendering::Hidden(Outcome::QuoteHiddenSyncRequired);
    let signed = f.tombstone(
        BurnAuthorization::TimeBased {
            sequenced_at: now,
            fired_at: at,
        },
        at,
    )?;
    let valid = verify_tombstone(&signed, &f.context())?;
    let mut forged = signed.clone();
    forged.statement.seq = Seq(2);
    let unchanged = rtk_codec::to_vec(&feed)?;
    let rejected = refused(
        verify_tombstone(&forged, &f.context()),
        Outcome::SignatureInvalid,
    );
    results.insert(
        "H-ADV-2",
        vec![check(
            "forged tombstone cannot delete or advance the feed",
            rejected && rtk_codec::to_vec(&feed)? == unchanged,
        )],
    );
    let mut weak = reply.clone();
    weak.burn = HeaderBurnClass::default();
    let weakening = refused(
        check_quote_class(&weak, &target, &f.envelope),
        Outcome::QuoteWeakensClass,
    );
    let entry = JournalEntry::after(
        &feed.journal_head(),
        Generation(1),
        DedupKey([1; 32]),
        AuthorityEvent::Burn(valid.notice()?).to_body()?,
    )?;
    feed.apply(&entry, Some(&valid), false)?;
    managed.apply_feed(&feed);
    let deleted = render(&feed, &managed, &quote, false, target.source, stale_at)?
        == QuoteRendering::Hidden(Outcome::TargetBurned);
    results.insert(
        "H-RPL-1",
        vec![
            check("reply to burned target hides its excerpt", deleted),
            check("quote cannot weaken target class", weakening),
        ],
    );
    results.insert(
        "H-RPL-2",
        vec![check(
            "never-held target is hidden while stale then redacted on sync",
            hidden && deleted && managed.marker(reply.source, quote.excerpt_digest).is_some(),
        )],
    );
    let mut restored: ManagedQuotes = rtk_codec::from_slice(&rtk_codec::to_vec(&managed)?)?;
    restored.track(reply.source, target.source, &quote)?;
    let mut empty_feed = BurnFeed::new(space());
    f.synchronize(&mut empty_feed, stale_at)?;
    results.insert(
        "H-RPL-5",
        vec![check(
            "durable redaction prevents retained ciphertext from rematerializing quote",
            render(
                &empty_feed,
                &restored,
                &quote,
                true,
                target.source,
                stale_at,
            )? == QuoteRendering::Hidden(Outcome::TargetBurned),
        )],
    );
    let copy = RecipientCopy::new(target.source, p(2), now);
    let mut stops = true;
    for action in [
        GatedAction::Egress,
        GatedAction::BridgePost,
        GatedAction::Notify,
    ] {
        stops &= external_delivery(
            &feed,
            action,
            &target,
            &copy,
            None,
            at,
            defaults::BURN_SYNC_MAX_STALENESS,
        )? == ExternalBurnDecision::CancelBeforeFirstByte;
        stops &= external_delivery(
            &feed,
            action,
            &target,
            &copy,
            Some(now),
            at,
            defaults::BURN_SYNC_MAX_STALENESS,
        )? == ExternalBurnDecision::AlreadyInFlightNotRecallable;
    }
    results.insert(
        "H-RACE-2",
        vec![check(
            "burn at the first-byte boundary cancels unsent copies and exposes in-flight copies",
            stops,
        )],
    );
    results.insert(
        "H-EFF-5",
        vec![check(
            "burn stops retries and never claims to recall a departed copy",
            stops,
        )],
    );

    let mut local = Message::new(rng, now, BurnTrigger::ViewOnce)?;
    local.receipts.push(Signed::sign(
        Receipt::new(
            ReceiptKind::DispatchAttempted,
            ReceiptSubject::Message(local.annotation.statement.message_ref()),
            Issuer::Device(d(2)),
            now,
        )?,
        &local.recipient,
    )?);
    let consumed = local.tombstone(
        BurnAuthorization::PerPrincipal {
            view_claims: vec![receipt_digest(&local.receipts[0])?],
        },
        now,
    )?;
    let consumed = verify_tombstone(&consumed, &local.context())?;
    let target = consumed.target()?;
    let mut local_only = true;
    for recipient in [p(1), p(2)] {
        let mut quotes = ManagedQuotes::default();
        quotes.track(
            MessageRef {
                seq: Seq(10),
                ..target
            },
            target,
            &quote,
        )?;
        local_only &=
            quotes.apply_burn(&consumed, recipient)?.len() == usize::from(recipient == p(2));
    }
    results.insert(
        "H-RPL-3",
        vec![check(
            "view-once consumption redacts only that principal",
            local_only,
        )],
    );
    Ok(())
}
