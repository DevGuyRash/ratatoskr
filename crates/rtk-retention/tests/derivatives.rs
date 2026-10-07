mod common;
use common::*;
use rtk_proto::*;
use rtk_retention::{derivatives::*, feed::*, integrity::verify_tombstone};
use rtk_types::{
    BurnClass, BurnTrigger::*, DurationMs, Generation, HasOutcome, Outcome, Seq, defaults,
};

fn source(seq: u64, days: u64) -> SourceClass {
    SourceClass {
        source: reference(seq),
        sequenced_at: time(0),
        burn: class([AfterDuration {
            after: DurationMs::from_days(days),
        }]),
        retention: envelope(0, Some(90)).retention,
    }
}
fn reply_class(target: &SourceClass) -> SourceClass {
    let (burn, retention) = inherit(std::slice::from_ref(target), time(1)).unwrap();
    SourceClass {
        source: reference(10),
        sequenced_at: time(1),
        burn: HeaderBurnClass {
            triggers: burn,
            hide_until_floor: false,
        },
        retention,
    }
}
fn fresh_feed(f: &Fixture, through: Seq, now: rtk_types::Timestamp) -> BurnFeed {
    let mut feed = BurnFeed::new(space());
    feed.finish_sync(
        &Signed::sign(
            BurnFeedHead {
                space: space(),
                journal: FeedHead {
                    position: 0,
                    hash: [0; 32],
                },
                through,
                at: now,
            },
            &f.broker,
        )
        .unwrap(),
        &f.broker_public,
        now,
    )
    .unwrap();
    feed
}

#[test]
fn strictest_derivative_does_not_restart_lifetime_and_floor_conflicts_refuse() {
    let sources = [source(1, 7), source(2, 2)];
    let (burn, retention) = inherit(&sources, day(1)).unwrap();
    assert!(burn.triggers().contains(&AtTime { at: day(2) }));
    assert_eq!(retention.ceiling(), Some(DurationMs::from_days(89)));
    assert!(inherit(&sources, day(2)).is_err());
    let mut reply = reply_class(&sources[0]);
    check_quote_class(&reply, &sources[0], &envelope(0, Some(90))).unwrap();
    reply.burn = class([AfterDuration {
        after: DurationMs::from_days(7),
    }]);
    assert_eq!(
        check_quote_class(&reply, &sources[0], &envelope(0, Some(90)))
            .unwrap_err()
            .outcome(),
        Outcome::QuoteWeakensClass
    );
    reply = reply_class(&sources[0]);
    assert_eq!(
        check_quote_class(&reply, &sources[0], &envelope(91, Some(100)))
            .unwrap_err()
            .outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    let mut source = source(1, 7);
    source.burn = class([ViewOnce]);
    let mut reply = reply_class(&source);
    reply.retention = envelope(7, Some(89)).retention;
    assert_eq!(
        check_quote_class(&reply, &source, &envelope(7, Some(90)))
            .unwrap_err()
            .outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    reply.burn.hide_until_floor = true;
    check_quote_class(&reply, &source, &envelope(7, Some(90))).unwrap();
}

#[test]
fn declassification_never_overrides_author_three_checks_or_secret_rule() {
    let allowed = DerivativePolicy {
        webhook: DerivativeValue::Allow,
        ..Default::default()
    };
    let no_burn = class([]);
    let make = || ExportChecks {
        kind: DerivativeKind::Webhook,
        source_space: space(),
        destination_space: None,
        author_policy: &allowed,
        consent_at: time(0),
        consent_freshness: defaults::CONSENT_FRESHNESS,
        author_consent_allows: true,
        creation_approved: true,
        effective_authority: true,
        space_allows: true,
        source_is_secret: false,
        source_burn: &no_burn,
        relax_inheritance: false,
        declassify_right: true,
    };
    assert!(!check_export(make(), time(0)).unwrap().declassified);
    let mut checks = make();
    checks.relax_inheritance = true;
    let decision = check_export(checks, time(0)).unwrap();
    assert!(decision.declassified);
    let denied = DerivativePolicy::default();
    let mut checks = make();
    checks.author_policy = &denied;
    checks.relax_inheritance = true;
    assert_eq!(
        check_export(checks, time(0))
            .unwrap_err()
            .outcome()
            .to_string(),
        "prohibited-combination:PC-35"
    );
    for which in 0..3 {
        let mut checks = make();
        match which {
            0 => checks.creation_approved = false,
            1 => checks.author_consent_allows = false,
            _ => checks.effective_authority = false,
        }
        assert!(check_export(checks, time(0)).is_err());
    }
    assert_eq!(
        check_export(make(), time(defaults::CONSENT_FRESHNESS.as_millis() + 1))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyStaleSyncRequired
    );
    let mut checks = make();
    checks.consent_freshness = DurationMs::from_hours(25);
    assert_eq!(
        check_export(checks, time(0))
            .unwrap_err()
            .outcome()
            .to_string(),
        "bound-violated:consent-freshness"
    );
    let mut checks = make();
    checks.kind = DerivativeKind::Bridge("slack");
    assert!(check_export(checks, time(0)).is_err());
    let mut bridge_allowed = allowed.clone();
    bridge_allowed.bridge_platforms.insert("slack".to_owned());
    let mut checks = make();
    checks.kind = DerivativeKind::Bridge("slack");
    checks.author_policy = &bridge_allowed;
    check_export(checks, time(0)).unwrap();
    let mut checks = make();
    checks.source_is_secret = true;
    assert_eq!(
        check_export(checks, time(0))
            .unwrap_err()
            .outcome()
            .to_string(),
        "prohibited-combination:PC-40"
    );
    for trigger in [ViewOnce, AfterNReads { n: 3 }] {
        let read_class = class([trigger]);
        let mut checks = make();
        checks.source_burn = &read_class;
        assert_eq!(
            check_export(checks, time(0)).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
    }
}

#[test]
fn quote_resolution_all_denials_and_unverified_sender_trust() {
    let f = Fixture::new([]);
    let feed = fresh_feed(&f, Seq(10), time(1));
    let target = source(1, 2);
    let reply = reply_class(&target);
    let mut quote = Quote {
        excerpt: Excerpt::Text("yes".into()),
        excerpt_digest: [0; 32],
    };
    quote.excerpt_digest = excerpt_digest(&quote.excerpt).unwrap();
    let managed = ManagedQuotes::default();
    let make = || QuoteContext {
        reply: &reply,
        target: target.source,
        quote: Some(&quote),
        held: Some(HeldTarget {
            class: &target,
            content: HeldContent::Text("yes indeed"),
            author_allows_quote: true,
            burned: false,
        }),

        feed: &feed,
        managed: &managed,
        max_staleness: defaults::BURN_SYNC_MAX_STALENESS,
    };
    assert_eq!(
        render_quote(make(), time(1)).unwrap(),
        QuoteRendering::Verified
    );
    let mut c = make();
    c.held = None;
    assert_eq!(
        render_quote(c, time(1)).unwrap(),
        QuoteRendering::Unverified
    );
    let mut c = make();
    c.held = None;
    c.quote = None;
    assert_eq!(
        render_quote(c, time(1)).unwrap(),
        QuoteRendering::Hidden(Outcome::TargetUnavailable)
    );
    let mut c = make();
    c.quote = None;
    assert_eq!(render_quote(c, time(1)).unwrap(), QuoteRendering::Bare);
    let mut c = make();
    c.held.as_mut().unwrap().content = HeldContent::Text("no");
    assert_eq!(
        render_quote(c, time(1)).unwrap_err().outcome(),
        Outcome::QuoteNotInTarget
    );
    let mut c = make();
    c.held.as_mut().unwrap().author_allows_quote = false;
    assert_eq!(
        render_quote(c, time(1)).unwrap(),
        QuoteRendering::Hidden(Outcome::QuoteDeniedByAuthor)
    );
    let mut c = make();
    c.held.as_mut().unwrap().burned = true;
    assert_eq!(
        render_quote(c, time(1)).unwrap(),
        QuoteRendering::Hidden(Outcome::TargetBurned)
    );
    let mut c = make();
    c.target.header_digest = rtk_types::HeaderDigest::from_bytes([9; 32]);
    assert_eq!(
        render_quote(c, time(1)).unwrap(),
        QuoteRendering::Hidden(Outcome::TargetMismatch)
    );
    let mut weak = reply.clone();
    weak.burn.triggers = BurnClass::none();
    let mut c = make();
    c.reply = &weak;
    assert_eq!(
        render_quote(c, time(1)).unwrap_err().outcome(),
        Outcome::QuoteWeakensClass
    );
    assert_eq!(
        render_quote(make(), time(DurationMs::from_mins(16).as_millis())).unwrap(),
        QuoteRendering::Hidden(Outcome::QuoteHiddenSyncRequired)
    );
    let stale_position = fresh_feed(&f, Seq(9), time(1));
    let mut c = make();
    c.feed = &stale_position;
    assert_eq!(
        render_quote(c, time(1)).unwrap(),
        QuoteRendering::Hidden(Outcome::QuoteHiddenSyncRequired)
    );
    let handle = rtk_types::SecretHandleId::from_bytes([4; 16]);
    let mut c = make();
    c.held.as_mut().unwrap().content = HeldContent::SecretHandle(handle);
    assert_eq!(
        render_quote(c, time(1)).unwrap_err().outcome(),
        Outcome::QuoteNotInTarget
    );
    let excerpt = Excerpt::SecretHandle(handle);
    let handle_quote = Quote {
        excerpt_digest: excerpt_digest(&excerpt).unwrap(),
        excerpt,
    };
    let mut c = make();
    c.quote = Some(&handle_quote);
    c.held.as_mut().unwrap().content = HeldContent::SecretHandle(handle);
    assert_eq!(render_quote(c, time(1)).unwrap(), QuoteRendering::Verified);
}

#[test]
fn global_quote_cascade_covers_never_held_targets_and_blocks_rematerialization() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let t = verify_tombstone(
        &f.tombstone(
            BurnAuthorization::TimeBased {
                sequenced_at: time(0),
                fired_at: day(1),
            },
            day(1),
        ),
        &f.context(),
    )
    .unwrap();
    let mut target = source(1, 1);
    target.source = t.target().unwrap();
    let reply = reply_class(&target);
    let excerpt = Excerpt::Text("yes".into());
    let quote = Quote {
        excerpt_digest: excerpt_digest(&excerpt).unwrap(),
        excerpt,
    };
    for recipient in [principal(1), principal(2)] {
        let mut feed = BurnFeed::new(space());
        let mut managed = ManagedQuotes::default();
        managed.track(reply.source, target.source, &quote).unwrap();
        let event = AuthorityEvent::Burn(t.notice().unwrap());
        let entry = JournalEntry::after(
            &feed.journal_head(),
            Generation(1),
            DedupKey([1; 32]),
            rtk_codec::to_vec(&event).unwrap(),
        )
        .unwrap();
        feed.apply(&entry, Some(&t), false).unwrap();
        let markers = managed.apply_burn(&t, recipient).unwrap();
        assert_eq!(markers.len(), 1);
        // Restart from the atomically stored cursor and markers, without old rosters/receipts.
        let feed = BurnFeed::resume(&rtk_codec::to_vec(&feed).unwrap()).unwrap();
        let mut managed: ManagedQuotes =
            rtk_codec::from_slice(&rtk_codec::to_vec(&managed).unwrap()).unwrap();
        assert!(!feed.catch_up_ready());
        // Simulate retained ciphertext decrypting to the original quote again.
        managed.track(reply.source, target.source, &quote).unwrap();
        let context = QuoteContext {
            reply: &reply,
            target: target.source,
            quote: Some(&quote),
            held: None,

            feed: &feed,
            managed: &managed,
            max_staleness: defaults::BURN_SYNC_MAX_STALENESS,
        };
        assert_eq!(
            render_quote(context, day(1)).unwrap(),
            QuoteRendering::Hidden(Outcome::TargetBurned)
        );
        assert!(managed.marker(reply.source, quote.excerpt_digest).is_some());
    }
}

#[test]
fn local_consumption_redacts_only_the_consuming_principal() {
    let mut f = Fixture::new([ViewOnce]);
    f.receipts
        .push(f.receipt(ReceiptKind::DispatchAttempted, time(1)));
    let t = verify_tombstone(
        &f.tombstone(
            BurnAuthorization::PerPrincipal {
                view_claims: vec![
                    rtk_retention::integrity::receipt_digest(&f.receipts[0]).unwrap(),
                ],
            },
            time(1),
        ),
        &f.context(),
    )
    .unwrap();
    let excerpt = Excerpt::Text("yes".into());
    let quote = Quote {
        excerpt_digest: excerpt_digest(&excerpt).unwrap(),
        excerpt,
    };
    for recipient in [principal(1), principal(2)] {
        let mut managed = ManagedQuotes::default();
        managed
            .track(reference(10), t.target().unwrap(), &quote)
            .unwrap();
        assert_eq!(
            managed.apply_burn(&t, recipient).unwrap().len(),
            usize::from(recipient == principal(2))
        );
    }
}

#[test]
fn external_burn_before_first_byte_cancels_after_first_byte_never_claims_recall() {
    let f = Fixture::new([]);
    let feed = fresh_feed(&f, Seq(1), time(0));
    let c = class([]);
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Egress,
            &c,
            true,
            false,
            time(0),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap(),
        ExternalBurnDecision::CancelBeforeFirstByte
    );
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Egress,
            &c,
            true,
            true,
            time(0),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap(),
        ExternalBurnDecision::AlreadyInFlightNotRecallable
    );
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Egress,
            &c,
            false,
            false,
            day(1),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap(),
        ExternalBurnDecision::Deferred
    );
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Egress,
            &c,
            false,
            false,
            time(0),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap(),
        ExternalBurnDecision::Eligible
    );
    assert!(
        external_delivery(
            &feed,
            GatedAction::Egress,
            &class([ViewOnce]),
            false,
            false,
            time(0),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .is_err()
    );
    assert!(
        external_delivery(
            &feed,
            GatedAction::GatewayDerivative,
            &c,
            false,
            false,
            day(1),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .is_err()
    );
}

#[test]
fn burned_acceptance_citation_is_exact() {
    assert_eq!(
        burned_citation(principal(1), time(42)),
        format!(
            "attested by {} at 42; content no longer available.",
            principal(1)
        )
    );
}

#[test]
fn a_later_legal_hold_does_not_repeat_quote_send_validation() {
    let f = Fixture::new([]);
    let feed = fresh_feed(&f, Seq(10), time(1));
    let mut target = source(1, 2);
    target.burn = class([ViewOnce]);
    let reply = reply_class(&target);
    check_quote_class(&reply, &target, &envelope(0, Some(90))).unwrap();
    assert!(check_quote_class(&reply, &target, &envelope(7, Some(90))).is_err());
    let quote = Quote {
        excerpt: Excerpt::Text("yes".into()),
        excerpt_digest: excerpt_digest(&Excerpt::Text("yes".into())).unwrap(),
    };
    let managed = ManagedQuotes::default();
    assert_eq!(
        render_quote(
            QuoteContext {
                reply: &reply,
                target: target.source,
                quote: Some(&quote),
                held: Some(HeldTarget {
                    class: &target,
                    content: HeldContent::Text("yes"),
                    author_allows_quote: true,
                    burned: false
                }),
                feed: &feed,
                managed: &managed,
                max_staleness: defaults::BURN_SYNC_MAX_STALENESS
            },
            time(1)
        )
        .unwrap(),
        QuoteRendering::Verified
    );
}
