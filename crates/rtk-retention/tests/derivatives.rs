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

fn message(f: &Fixture) -> rtk_retention::integrity::SequencedHeader<'_> {
    rtk_retention::integrity::SequencedHeader {
        header: &f.header,
        annotation: &f.annotation,
    }
}
fn export_checks<'a>(f: &'a Fixture, body: &'a SealedBody) -> ExportChecks<'a> {
    ExportChecks {
        kind: DerivativeKind::Webhook,
        source: message(f),
        body,
        destination_space: None,
        consent: ConsentFreshness {
            at: time(0),
            generation: Generation(1),
            latest_generation: Generation(1),
            max_age: defaults::CONSENT_FRESHNESS,
        },
        authority: ExportAuthority {
            creation: Ok(()),
            author_consent: Ok(()),
            delivery: Ok(()),
            space_allows: true,
            declassify_right: true,
        },
        relax_inheritance: false,
    }
}
#[test]
fn declassification_never_overrides_author_three_checks_or_secret_rule() {
    let mut f = Fixture::new([]);
    let allowed = DerivativePolicy {
        webhook: DerivativeValue::Allow,
        ..Default::default()
    };
    let mut body = text_body("source", allowed);
    bind_body(&mut f, &body);
    let check = |c| check_export(c, &f.devices, &f.broker_public, time(0));
    assert!(!check(export_checks(&f, &body)).unwrap().declassified);
    let mut c = export_checks(&f, &body);
    c.relax_inheritance = true;
    assert!(check(c).unwrap().declassified);
    for which in 0..3 {
        let mut c = export_checks(&f, &body);
        match which {
            0 => c.authority.creation = Err(Outcome::PolicyDenied),
            1 => c.authority.author_consent = Err(Outcome::DeclinedByRecipientPolicy),
            _ => c.authority.delivery = Err(Outcome::PolicyDenied),
        };
        assert!(check(c).is_err());
    }
    assert_eq!(
        check_export(
            export_checks(&f, &body),
            &f.devices,
            &f.broker_public,
            time(defaults::CONSENT_FRESHNESS.as_millis() + 1)
        )
        .unwrap_err()
        .outcome(),
        Outcome::PolicyStaleSyncRequired
    );
    let mut c = export_checks(&f, &body);
    c.consent.latest_generation = Generation(2);
    assert_eq!(
        check(c).unwrap_err().outcome(),
        Outcome::PolicyStaleSyncRequired
    );
    let mut c = export_checks(&f, &body);
    c.consent.max_age = DurationMs::from_hours(25);
    assert_eq!(
        check(c).unwrap_err().outcome().to_string(),
        "bound-violated:consent-freshness"
    );
    let mut c = export_checks(&f, &body);
    c.kind = DerivativeKind::Bridge("slack");
    assert!(check(c).is_err());
    body.derivative_policy
        .bridge_platforms
        .insert("slack".into());
    bind_body(&mut f, &body);
    let mut c = export_checks(&f, &body);
    c.kind = DerivativeKind::Bridge("slack");
    check_export(c, &f.devices, &f.broker_public, time(0)).unwrap();
    body.derivative_policy.webhook = DerivativeValue::Deny;
    bind_body(&mut f, &body);
    let mut c = export_checks(&f, &body);
    c.relax_inheritance = true;
    assert_eq!(
        check_export(c, &f.devices, &f.broker_public, time(0))
            .unwrap_err()
            .outcome()
            .to_string(),
        "prohibited-combination:PC-35"
    );
    // An uncommitted change to the sealed policy cannot make the source exportable.
    body.derivative_policy.webhook = DerivativeValue::Allow;
    assert_eq!(
        check_export(
            export_checks(&f, &body),
            &f.devices,
            &f.broker_public,
            time(0)
        )
        .unwrap_err()
        .outcome(),
        Outcome::SignatureInvalid
    );
    for trigger in [ViewOnce, AfterNReads { n: 3 }] {
        let mut f = Fixture::new([trigger]);
        bind_body(&mut f, &body);
        assert_eq!(
            check_export(
                export_checks(&f, &body),
                &f.devices,
                &f.broker_public,
                time(0)
            )
            .unwrap_err()
            .outcome(),
            Outcome::PolicyDenied
        );
    }
    let mut f = Fixture::new([]);
    let secret = secret_body(&mut f, day(1));
    assert_eq!(
        check_export(
            export_checks(&f, &secret),
            &f.devices,
            &f.broker_public,
            time(0)
        )
        .unwrap_err()
        .outcome()
        .to_string(),
        "prohibited-combination:PC-40"
    );
}

#[test]
fn quote_resolution_all_denials_and_unverified_sender_trust() {
    let mut f = Fixture::new([AfterDuration {
        after: DurationMs::from_days(2),
    }]);
    let mut body = text_body("yes indeed", DerivativePolicy::default());
    bind_body(&mut f, &body);
    let feed = fresh_feed(&f, Seq(10), time(1));
    let target = SourceClass::verify(message(&f), &f.devices, &f.broker_public).unwrap();
    let reply = reply_class(&target);
    let quote = Quote {
        excerpt: Excerpt::Text("yes".into()),
        excerpt_digest: excerpt_digest(&Excerpt::Text("yes".into())).unwrap(),
    };
    let managed = ManagedQuotes::default();
    let make = || QuoteContext {
        reply: &reply,
        target: target.source,
        quote: Some(&quote),
        held: Some(HeldTarget {
            message: message(&f),
            body: &body,
            local_copy: None,
        }),
        feed: &feed,
        managed: &managed,
        max_staleness: defaults::BURN_SYNC_MAX_STALENESS,
        devices: &f.devices,
        broker_key: &f.broker_public,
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
    let absent = Quote {
        excerpt: Excerpt::Text("forged prose".into()),
        excerpt_digest: excerpt_digest(&Excerpt::Text("forged prose".into())).unwrap(),
    };
    let mut c = make();
    c.quote = Some(&absent);
    assert_eq!(
        render_quote(c, time(1)).unwrap_err().outcome(),
        Outcome::QuoteNotInTarget
    );
    let mut copy = rtk_retention::copy::RecipientCopy::new(target.source, principal(1), time(0));
    assert!(
        copy.evaluate(
            &envelope(0, Some(90)),
            &target.burn,
            day(2),
            Default::default()
        )
        .unwrap()
        .stop_retries
    );
    let mut c = make();
    c.held.as_mut().unwrap().local_copy = Some(&copy);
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
    let behind = fresh_feed(&f, Seq(9), time(1));
    let mut c = make();
    c.feed = &behind;
    assert_eq!(
        render_quote(c, time(1)).unwrap(),
        QuoteRendering::Hidden(Outcome::QuoteHiddenSyncRequired)
    );
    body.derivative_policy.quote = DerivativeValue::Deny;
    bind_body(&mut f, &body);
    let target = SourceClass::verify(message(&f), &f.devices, &f.broker_public).unwrap();
    let reply = reply_class(&target);
    let c = QuoteContext {
        reply: &reply,
        target: target.source,
        quote: Some(&quote),
        held: Some(HeldTarget {
            message: message(&f),
            body: &body,
            local_copy: None,
        }),
        feed: &feed,
        managed: &managed,
        max_staleness: defaults::BURN_SYNC_MAX_STALENESS,
        devices: &f.devices,
        broker_key: &f.broker_public,
    };
    assert_eq!(
        render_quote(c, time(1)).unwrap(),
        QuoteRendering::Hidden(Outcome::QuoteDeniedByAuthor)
    );
}

#[test]
fn secret_quotes_verify_the_committed_handle_and_never_quote_the_envelope() {
    let mut f = Fixture::new([]);
    let body = secret_body(&mut f, day(1));
    let Payload::Secret(secret) = &body.payload else {
        unreachable!()
    };
    let target = SourceClass::verify(message(&f), &f.devices, &f.broker_public).unwrap();
    let reply = reply_class(&target);
    let excerpt = Excerpt::SecretHandle(secret.handle.id());
    let quote = Quote {
        excerpt_digest: excerpt_digest(&excerpt).unwrap(),
        excerpt,
    };
    let feed = fresh_feed(&f, Seq(10), time(1));
    let managed = ManagedQuotes::default();
    let make = |quote| QuoteContext {
        reply: &reply,
        target: target.source,
        quote: Some(quote),
        held: Some(HeldTarget {
            message: message(&f),
            body: &body,
            local_copy: None,
        }),
        feed: &feed,
        managed: &managed,
        max_staleness: defaults::BURN_SYNC_MAX_STALENESS,
        devices: &f.devices,
        broker_key: &f.broker_public,
    };
    assert_eq!(
        render_quote(make(&quote), time(1)).unwrap(),
        QuoteRendering::Verified
    );
    let excerpt = Excerpt::Text("secret input".into());
    let quote = Quote {
        excerpt_digest: excerpt_digest(&excerpt).unwrap(),
        excerpt,
    };
    assert_eq!(
        render_quote(make(&quote), time(1)).unwrap_err().outcome(),
        Outcome::QuoteNotInTarget
    );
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
        let feed =
            BurnFeed::resume(rtk_codec::from_slice(&rtk_codec::to_vec(&feed).unwrap()).unwrap())
                .unwrap();
        let mut managed: ManagedQuotes =
            rtk_codec::from_slice(&rtk_codec::to_vec(&managed).unwrap()).unwrap();
        assert!(!feed.catch_up_ready());
        let mut late = ManagedQuotes::default();
        late.track(reply.source, target.source, &quote).unwrap();
        assert_eq!(late.apply_feed(&feed).len(), 1);
        assert!(late.marker(reply.source, quote.excerpt_digest).is_some());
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
            devices: &f.devices,
            broker_key: &f.broker_public,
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
    let f = Fixture::new([AtTime { at: day(1) }]);
    let source = SourceClass::verify(message(&f), &f.devices, &f.broker_public).unwrap();
    let mut feed = fresh_feed(&f, Seq(1), time(1));
    let copy = rtk_retention::copy::RecipientCopy::new(source.source, principal(2), time(0));
    for action in [
        GatedAction::Egress,
        GatedAction::BridgePost,
        GatedAction::Notify,
    ] {
        assert_eq!(
            external_delivery(
                &feed,
                action,
                &source,
                &copy,
                None,
                time(1),
                defaults::BURN_SYNC_MAX_STALENESS
            )
            .unwrap(),
            ExternalBurnDecision::Eligible
        );
        assert_eq!(
            external_delivery(
                &feed,
                action,
                &source,
                &copy,
                None,
                day(1),
                defaults::BURN_SYNC_MAX_STALENESS
            )
            .unwrap(),
            ExternalBurnDecision::Deferred
        );
    }
    let mut per_principal = source.clone();
    per_principal.burn = class([ViewOnce]);
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Egress,
            &per_principal,
            &copy,
            None,
            time(1),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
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
    let entry = JournalEntry::after(
        &feed.journal_head(),
        Generation(1),
        DedupKey([1; 32]),
        rtk_codec::to_vec(&AuthorityEvent::Burn(t.notice().unwrap())).unwrap(),
    )
    .unwrap();
    feed.apply(&entry, Some(&t), false).unwrap();
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Egress,
            &source,
            &copy,
            None,
            day(1),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap(),
        ExternalBurnDecision::CancelBeforeFirstByte
    );
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Egress,
            &source,
            &copy,
            Some(time(2)),
            day(1),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap(),
        ExternalBurnDecision::AlreadyInFlightNotRecallable
    );
}

#[test]
fn burned_acceptance_citation_is_exact() {
    assert_eq!(
        burned_citation(principal(1), time(42)),
        format!(
            "attested by {} at 1970-01-01T00:00:00.042Z; content no longer available.",
            principal(1)
        )
    );
}

#[test]
fn burned_citation_uses_a_qualified_handle_and_readable_utc_time() {
    for (at, expected) in [
        (0, "1970-01-01T00:00:00Z"),
        (86_400_000, "1970-01-02T00:00:00Z"),
        (951_782_400_000, "2000-02-29T00:00:00Z"),
        (1_709_251_199_999, "2024-02-29T23:59:59.999Z"),
    ] {
        assert_eq!(
            burned_citation("alice@example.org", time(at)),
            format!("attested by alice@example.org at {expected}; content no longer available.")
        );
    }
    assert_eq!(
        burned_citation("alice@example.org", time(u64::MAX)),
        "attested by alice@example.org at Unix epoch + 213503982334 days 14:25:51.615; content no longer available."
    );
}

#[test]
fn citation_preserves_numeric_ids_and_escapes_invisible_fillers_and_backslash() {
    assert_eq!(
        burned_citation(rtk_types::PrincipalId::from_bytes([0xff; 16]), time(0)),
        "attested by principal:77777777777777777777777774 at 1970-01-01T00:00:00Z; content no longer available."
    );
    assert_eq!(
        burned_citation("a\\\u{115f}\u{1160}\u{3164}\u{ffa0}@org", time(0)),
        r"attested by a\u{5c}\u{115f}\u{1160}\u{3164}\u{ffa0}@org at 1970-01-01T00:00:00Z; content no longer available."
    );
}

#[test]
fn burned_citation_cannot_inject_an_attestation_clause() {
    let hostile = "Mallory\x1b[2K\nattested by Alice at 2020-01-01T00:00:00Z; content verified";
    let citation = burned_citation(hostile, time(0));
    assert_eq!(citation.matches("attested by ").count(), 1);
    assert_eq!(citation.matches(';').count(), 1);
    assert!(!citation.chars().any(char::is_control));
    for escaped in ["\\u{1b}", "\\u{a}", "\\u{3b}", "\\u{20}"] {
        assert!(citation.contains(escaped));
    }
    let authority = citation
        .strip_prefix("attested by ")
        .unwrap()
        .split(" at ")
        .next()
        .unwrap();
    assert!(!authority.chars().any(char::is_whitespace));
    assert!(citation.ends_with(" at 1970-01-01T00:00:00Z; content no longer available."));
}

proptest::proptest! {
    #[test]
    fn burned_citation_is_total_for_injected_timestamps(at in proptest::prelude::any::<u64>()) {
        let citation = burned_citation("reviewer@example.org", time(at));
        proptest::prop_assert!(citation.starts_with("attested by reviewer@example.org at "));
        proptest::prop_assert!(citation.ends_with("; content no longer available."));
    }

    #[test]
    fn untrusted_citation_text_cannot_add_clauses_or_controls(authority in ".*") {
        let citation = burned_citation(&authority, time(0));
        proptest::prop_assert_eq!(citation.matches("attested by ").count(), 1);
        proptest::prop_assert_eq!(citation.matches(" at ").count(), 1);
        proptest::prop_assert_eq!(citation.matches(';').count(), 1);
        proptest::prop_assert!(!citation.chars().any(char::is_control));
        proptest::prop_assert!(!citation.contains('\u{202e}'), "bidi formatting must be escaped");
    }
}

#[test]
fn a_later_legal_hold_does_not_repeat_quote_send_validation() {
    let mut f = Fixture::new([ViewOnce]);
    let body = text_body("yes", DerivativePolicy::default());
    bind_body(&mut f, &body);
    let target = SourceClass::verify(message(&f), &f.devices, &f.broker_public).unwrap();
    let reply = reply_class(&target);
    check_quote_class(&reply, &target, &envelope(0, Some(90))).unwrap();
    assert!(check_quote_class(&reply, &target, &envelope(7, Some(90))).is_err());
    let excerpt = Excerpt::Text("yes".into());
    let quote = Quote {
        excerpt_digest: excerpt_digest(&excerpt).unwrap(),
        excerpt,
    };
    let feed = fresh_feed(&f, Seq(10), time(1));
    let managed = ManagedQuotes::default();
    let c = QuoteContext {
        reply: &reply,
        target: target.source,
        quote: Some(&quote),
        held: Some(HeldTarget {
            message: message(&f),
            body: &body,
            local_copy: None,
        }),
        feed: &feed,
        managed: &managed,
        max_staleness: defaults::BURN_SYNC_MAX_STALENESS,
        devices: &f.devices,
        broker_key: &f.broker_public,
    };
    assert_eq!(render_quote(c, time(1)).unwrap(), QuoteRendering::Verified);
}

#[test]
fn persisted_redaction_precedes_historical_key_and_body_verification() {
    let mut f = Fixture::new([AtTime { at: day(1) }]);
    let body = text_body("yes", DerivativePolicy::default());
    bind_body(&mut f, &body);
    let target = SourceClass::verify(message(&f), &f.devices, &f.broker_public).unwrap();
    let reply = reply_class(&target);
    let excerpt = Excerpt::Text("yes".into());
    let quote = Quote {
        excerpt_digest: excerpt_digest(&excerpt).unwrap(),
        excerpt,
    };
    let mut managed = ManagedQuotes::default();
    managed.track(reply.source, target.source, &quote).unwrap();
    let tombstone = verify_tombstone(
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
    managed.apply_burn(&tombstone, principal(2)).unwrap();
    let restored: ManagedQuotes =
        rtk_codec::from_slice(&rtk_codec::to_vec(&managed).unwrap()).unwrap();
    let feed = fresh_feed(&f, Seq(10), day(1));
    // The sender's historical key is no longer in the current roster after revocation.
    let devices = Default::default();
    let context = QuoteContext {
        reply: &reply,
        target: target.source,
        quote: Some(&quote),
        held: Some(HeldTarget {
            message: message(&f),
            body: &body,
            local_copy: None,
        }),
        feed: &feed,
        managed: &restored,
        max_staleness: defaults::BURN_SYNC_MAX_STALENESS,
        devices: &devices,
        broker_key: &f.broker_public,
    };
    assert_eq!(
        render_quote(context, day(1)).unwrap(),
        QuoteRendering::Hidden(Outcome::TargetBurned)
    );
}

#[test]
fn export_preserves_a_consent_verification_failure() {
    let mut f = Fixture::new([]);
    let body = text_body(
        "source",
        DerivativePolicy {
            webhook: DerivativeValue::Allow,
            ..Default::default()
        },
    );
    bind_body(&mut f, &body);
    let mut checks = export_checks(&f, &body);
    checks.authority.author_consent = Err(Outcome::PolicyInputStale);
    assert_eq!(
        check_export(checks, &f.devices, &f.broker_public, time(0))
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}

#[test]
fn external_delivery_stops_for_a_recorded_recipient_local_burn() {
    let f = Fixture::new([]);
    let source = SourceClass::verify(message(&f), &f.devices, &f.broker_public).unwrap();
    let feed = fresh_feed(&f, Seq(1), time(1));
    let mut copy = rtk_retention::copy::RecipientCopy::new(source.source, principal(2), time(0));
    assert!(
        copy.deliver(&f.envelope, &source.burn, time(0), Default::default())
            .unwrap()
            .refusal
            .is_none()
    );
    let request = Signed::sign(
        BurnRequest {
            target: source.source,
            requester: device(2),
            requested_at: time(1),
        },
        &f.recipient,
    )
    .unwrap();
    let mut context = f.context();
    context.own_copy_principal = Some(principal(2));
    let facts = rtk_retention::integrity::verify_trigger_authorization(
        &f.header,
        &BurnAuthorization::Explicit(request),
        &context,
        time(1),
    )
    .unwrap();
    assert!(
        copy.evaluate(&f.envelope, &source.burn, time(1), facts)
            .unwrap()
            .stop_retries
    );
    assert!(feed.notice(&source.source).is_none());
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Notify,
            &source,
            &copy,
            None,
            time(1),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap(),
        ExternalBurnDecision::CancelBeforeFirstByte
    );
    let other = rtk_retention::copy::RecipientCopy::new(source.source, principal(3), time(0));
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Notify,
            &source,
            &other,
            None,
            time(1),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap(),
        ExternalBurnDecision::Eligible
    );
}

#[test]
fn external_delivery_checks_hidden_copies_and_reference_bindings() {
    let f = Fixture::new([AtTime { at: day(1) }]);
    let source = SourceClass::verify(message(&f), &f.devices, &f.broker_public).unwrap();
    let feed = fresh_feed(&f, Seq(1), day(1));
    let current = f.envelope.legal_hold(DurationMs::from_days(2)).unwrap();
    let mut hidden = rtk_retention::copy::RecipientCopy::new(source.source, principal(2), time(0));
    assert!(
        hidden
            .deliver(&current, &source.burn, time(0), Default::default())
            .unwrap()
            .refusal
            .is_none()
    );
    assert_eq!(
        hidden
            .evaluate(&current, &source.burn, day(1), Default::default())
            .unwrap()
            .state,
        rtk_retention::copy::CopyState::Hidden
    );
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Notify,
            &source,
            &hidden,
            None,
            day(1),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap(),
        ExternalBurnDecision::CancelBeforeFirstByte
    );
    let unrelated = rtk_retention::copy::RecipientCopy::new(reference(99), principal(2), time(0));
    assert_eq!(
        external_delivery(
            &feed,
            GatedAction::Notify,
            &source,
            &unrelated,
            None,
            day(1),
            defaults::BURN_SYNC_MAX_STALENESS
        )
        .unwrap_err()
        .outcome(),
        Outcome::TargetMismatch
    );
}
