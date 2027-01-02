//! Prefetch, one-use redemption and journaled revocation in both orders (PRD §13.4, §13.8, §21.2).
pub(super) mod reach;
use super::*;
use rtk_crypto::ComputePool;
use rtk_env::ManualClock;
use rtk_labels::{labels::LabelHistory, ledger::DisclosureLedger};
use rtk_links::{
    LinkVerb, RetrievalMode, linkbox,
    machine::{ActionFacts, CreateSpec, CreationAuthority, IpClass, NewLink, State},
    serving::{BrokerSigner, LinkStore, Method, ServeRequest, apply_authority},
    urls::{Fragment, OpenUrl, PublicLinkUrl, new_link_id},
};
use rtk_policy::{OperationRegistry, Right};
use rtk_proto::{ArgsCommitment, AttemptRecord, BrokerId, LedgerId, Scope};
use rtk_store::{
    JournalApplier, JournalStore, PrimaryStore, RestoreDecision, SequencerLease,
    SqliteJournalStore, SqlitePrimaryStore,
};
use rtk_types::{LinkLevel, ReachClass};
use std::{future::ready, sync::Arc};

/// Supply the simulated ceremony over exactly the resolved scope in the transport rehearsal.
pub(super) fn prepare(
    spec: CreateSpec,
    authority: &CreationAuthority,
    now: Timestamp,
    registry: &OperationRegistry,
) -> rtk_links::Result<rtk_links::machine::CreationPlan> {
    let draft = rtk_links::machine::resolve(spec, authority, now, registry, &Default::default())?;
    let confirmation = draft.declaration().confirmation_scope()?;
    let scope = draft.declaration().scope.digest()?;
    draft.authorize(Some(confirmation), Some(scope))
}

pub(super) async fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    signer: &SigningKey,
    broker_key: &SigningKey,
    now: Timestamp,
    compute: Arc<ComputePool>,
    notice: &super::retention::NoticeSource,
) -> Result<(), Error> {
    let safe = LinkRequest {
        level: LinkLevel::L2,
        reader: ReachClass::R3,
        now,
        expiry: Some(now.saturating_add(DurationMs::from_hours(1))),
        author_allows: true,
        ..Default::default()
    };
    let registry = OperationRegistry::core();
    let checks = results.entry("H-LNK-3").or_default();
    use rtk_policy::{LinkForbiddenReason as Reason, LinkRequest, PolicyError};
    checks.push(check(
        "native L2 is available with both factors",
        matches!(
            rtk_policy::evaluate_link(&registry, &safe)?.verdict,
            rtk_policy::LinkVerdict::SafeOnOpeningPath
        ),
    ));
    for (reason, invalid) in [
        (
            Reason::PassphraseOnly,
            LinkRequest {
                passphrase_only: true,
                ..safe.clone()
            },
        ),
        (
            Reason::PassphraseOutsideIdentityLayer,
            LinkRequest {
                passphrase_outside_identity: true,
                ..safe.clone()
            },
        ),
        (
            Reason::SecretInQuery,
            LinkRequest {
                secret_in_query: true,
                ..safe.clone()
            },
        ),
        (
            Reason::CredentialInPath,
            LinkRequest {
                credential_in_path: true,
                ..safe
            },
        ),
    ] {
        checks.push(check(&format!("reject {reason:?}"),
            matches!(rtk_policy::evaluate_link(&registry, &invalid), Err(PolicyError::LinkForbidden(found)) if found == reason),
        ));
    }
    let header = |passes| {
        format!(
            "rtk-linkbox-pw/1 argon2id m=65536 t={passes} p=1 s={}",
            "00".repeat(16)
        )
    };
    checks.push(check(
        "excessive inner-box work factor refused before key derivation",
        linkbox::parse_passphrase_header(header(3).as_bytes()).is_ok()
            && refused(
                linkbox::parse_passphrase_header(header(99999).as_bytes()),
                Outcome::Failed,
            ),
    ));
    let directory = tempfile::tempdir().map_err(|_| Error::Worker)?;
    let path = directory.path().join("links.db");
    let primary = SqlitePrimaryStore::open(&path)?;
    let journal = SqliteJournalStore::in_memory()?;
    let lease = SequencerLease::new(Generation(1), BrokerId([3; 32]));
    primary
        .advance_generation(space(), lease.generation, lease.holder)
        .await?;
    journal
        .advance_generation(Scope::Space(space()), lease.generation, lease.holder)
        .await?;
    let clock = ManualClock::new(now);
    let store = LinkStore {
        primary: &primary,
        authority: &journal,
        clock: &clock,
        space: space(),
        lease,
        restore: &RestoreDecision::Serve,
        apply: apply_authority::<<SqlitePrimaryStore as JournalApplier>::ApplyTxn>,
    };
    let broker = BrokerSigner {
        id: lease.holder,
        key: broker_key,
        compute,
    };
    let facts = ActionFacts {
        admission_key: None,
        creator_authorized: true,
        revoked_capabilities: Default::default(),
        visible: true,
        rate_allowed: true,
        burned: false,
        author_allows: true,
        delegate_authorized: true,
        burn_synchronized: true,
    };
    let authority = CreationAuthority {
        rights: [Right::new("link:create:L1")?, Right::new("declassify")?].into(),
        level_enabled: true,
        creator_active: true,
        creator_revocation_ids: vec![signer.verifying_key().to_bytes().to_vec()],
        source_label: ConfidentialityLabel::Sealed,
        ceiling_at: None,
        locked: false,
        gateway_accepted: false,
        approved_scope: None,
        confirmed_scope: None,
    };
    let mut ledger = DisclosureLedger::new(space());
    let effect_key = EffectKey::generate(rng);
    let shortener = super::origin::Loopback::new().await?;
    for (n, mode) in [
        (1u8, RetrievalMode::Once),
        (2, RetrievalMode::Repeatable),
        (3, RetrievalMode::Repeatable),
    ] {
        let link = new_link_id(rng);
        let spec = CreateSpec {
            id: link,
            creator: p(1),
            device: d(1),
            space: space(),
            ledger: LedgerId([n; 16]),
            level: LinkLevel::L1,
            verb: LinkVerb::View,
            mode: Some(mode),
            expiry: None,
            uses: None,
            sources: if n == 3 {
                vec![rtk_links::machine::SnapshotSource {
                    message: notice.target.source,
                    kind: rtk_types::Kind::Text,
                    derivative_allowed: true,
                    per_principal_burn: false,
                    burn_at: Some(notice.burned_at),
                    ceiling_at: None,
                }]
            } else {
                vec![]
            },
            gateway: None,
            shortener: (n == 3).then(|| shortener.origin.clone()),
            approve_on_redeem: false,
            join_target: None,
            guest_threads: BTreeSet::new(),
            enrollment_org: None,
            receiver: None,
            reader: ReachClass::R3,
            admission_key: None,
        };
        if n == 1 {
            // Keep the gateway and drop-box futures off the caller's worker stack.
            Box::pin(reach::run(
                results.entry("H-RCH-1").or_default(),
                rng,
                signer,
                &store,
                &broker,
                &facts,
                spec.clone(),
            ))
            .await?;
        }
        let plan = prepare(spec, &authority, now, &registry)?;
        let attempt = plan.disclosure_event(
            AttemptRecord {
                attempt_id: AttemptId::from_bytes([n; 16]),
                effect_id: EffectId::from_bytes([n; 32]),
                request_id: request(),
                claim_generation: Generation(1),
                effect_class: plan.operation().effect_class,
                executor: d(1),
                time: now,
                disclosure_ref: None,
                args_commitment: ArgsCommitment([0; 32]),
            },
            &effect_key,
            signer,
        )?;
        ledger.replay_for_exported_object(
            attempt,
            rtk_labels::ledger::ExportedObjectId::Link(link),
            Seq(n.into()),
            &mut LabelHistory::new(),
        )?;
        let live = plan.activate(&ledger, &effect_key, now)?;
        let url = PublicLinkUrl::parse(&format!(
            "https://broker.invalid/l/{}",
            data_encoding::BASE32_NOPAD.encode(link.as_bytes())
        ))?;
        let fragment = Fragment::generate(url.origin().clone());
        let provenance = linkbox::Provenance {
            link,
            creator: p(1),
            device: d(1),
            created_at: now,
            level: LinkLevel::L1,
            source_label: ConfidentialityLabel::Sealed,
            view_kind: None,
            content_digest: [0; 32],
        };
        let ciphertext = linkbox::seal(
            &fragment,
            None,
            provenance.clone(),
            b"snapshot",
            signer,
            rng,
        )?;
        if n == 2 {
            let short = "https://short.invalid/example";
            let shared = fragment.share(short)?;
            let mut native = OpenUrl::parse(&shared)?;
            let wrong = PublicLinkUrl::new(rtk_net::Origin::parse("https://wrong.invalid")?, link)?;
            let checks = results.entry("H-LNK-2").or_default();
            checks.push(check(
                "native requests omit the fragment and reject an unpinned origin",
                native.destination().url() == short
                    && refused(native.redirect(wrong.as_str()), Outcome::PolicyDenied)
                    && native.destination().url() == short,
            ));
            native.redirect(url.as_str())?;
            checks.push(check(
                "native redirect keeps the original pin",
                native.verify_final_origin().is_ok() && native.destination().url() == url.as_str(),
            ));
            // A browser inherits the original fragment on a redirect with no fragment.
            let (_, inherited) = shared.split_once('#').ok_or(Error::Malformed)?;
            let browser = zeroize::Zeroizing::new(format!("{}#{inherited}", wrong.as_str()));
            let landing = OpenUrl::parse(&browser)?;
            checks.push(check(
                "the shortener operator can recover the key via its browser landing page",
                landing.destination().origin() == wrong.origin()
                    && linkbox::decrypt(&ciphertext, &landing.fragment, None)?.creator_hint()
                        == (p(1), d(1)),
            ));
        }
        let row = NewLink::new(live, Some(ciphertext.clone()), None)?;
        store.create(row, vec![n]).await?;
        let request = |method| ServeRequest {
            link,
            method,
            authorization: None,
            gateway: None,
            ip: IpClass::Public,
        };
        let once = mode == RetrievalMode::Once;
        let mut prefetched = true;
        let mut fetched = None;
        for _ in 0..2 {
            let reply = store
                .serve(request(Method::Get), ready(Ok(facts.clone())), &broker)
                .await?;
            if !once {
                fetched = Some(reply.body().clone());
            }
            prefetched &= reply.status() == 200
                && if once {
                    reply.body().starts_with(b"Ratatoskr link")
                } else {
                    reply.body().as_slice() == ciphertext
                };
        }
        if n == 3 {
            // Resolve a loopback HTTPS alias once. The browser model retains
            // the destination after the alias service stops responding.
            let shared = fragment.share(&format!("{}/cached", shortener.origin))?;
            let mut cached = OpenUrl::parse(&shared)?;
            let fetch = |request: rtk_net::HttpRequest, _| {
                let store = &store;
                let broker = &broker;
                let facts = facts.clone();
                async move {
                    let target = PublicLinkUrl::parse(request.destination.url())?;
                    let reply = store
                        .serve(
                            ServeRequest {
                                link: target.id(),
                                method: Method::Get,
                                authorization: None,
                                gateway: None,
                                ip: IpClass::Public,
                            },
                            ready(Ok(facts)),
                            broker,
                        )
                        .await?;
                    let (parts, body) = reply.into_parts();
                    Ok(rtk_net::HttpResponse {
                        status: parts.status,
                        headers: parts.headers,
                        body,
                        first_byte_written: true,
                        internal_exception: None,
                    })
                }
            };
            let resolve = async {
                Ok::<_, Error>(
                    rtk_links::client::fetch_box_with(
                        &shortener.network,
                        &mut cached,
                        false,
                        fetch,
                    )
                    .await?,
                )
            };
            let (_, copy) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                tokio::try_join!(
                    shortener.redirect("GET /cached HTTP/1.1", url.as_str()),
                    resolve
                )
            })
            .await
            .map_err(|_| Error::Worker)??;
            let target = PublicLinkUrl::parse(cached.destination().url())?;
            let before = store.inspect(target.id()).await?;
            let source = notice.target.source;
            clock.set(notice.burned_at);
            let mut denied = true;
            for method in [Method::Get, Method::Post] {
                let reply = store
                    .serve(
                        ServeRequest {
                            link: target.id(),
                            ..request(method)
                        },
                        ready(Ok(facts.clone())),
                        &broker,
                    )
                    .await?;
                denied &= reply.status() == 404 && reply.body().as_slice() != copy.as_slice();
            }
            results.entry("H-LNK-2").or_default().push(check(
                crate::coverage::CACHED_BURN,
                prefetched
                    && target == url
                    && cached.verify_final_origin().is_ok()
                    && notice.before.notice(&source).is_none()
                    && notice.after.notice(&source).is_some()
                    && before.declaration().scope
                        == rtk_proto::ApprovalScope::Resolved(vec![(
                            source.seq,
                            source.header_digest,
                        )])
                    && before.state(now) == State::Live
                    && before.declaration().expiry == notice.burned_at
                    && before.state(notice.burned_at) == State::Expired
                    && denied
                    && store.redemption_receipt(link, 1).await?.is_none()
                    && linkbox::decrypt(&copy, &cached.fragment, None)?.creator_hint()
                        == (p(1), d(1)),
            ));
            continue;
        }
        let preflight = super::preflight::preview(
            now,
            rtk_explain::preflight::ActionKind::Link(LinkRequest {
                level: LinkLevel::L1,
                reader: ReachClass::R3,
                retrieval: mode,
                now,
                expiry: Some(now.saturating_add(DurationMs::from_hours(1))),
                author_allows: true,
                ..Default::default()
            }),
            None,
        )?;
        let before = store.inspect(link).await?;
        let untouched = before.redemptions() == 0
            && before.state(now) == State::Live
            && before.ciphertext_present()
            && store.redemption_receipt(link, 1).await?.is_none();
        results.entry("H-APR-4").or_default().push(check(
            "link preflight leaves use and receipt unspent",
            untouched && preflight.action == rtk_explain::preflight::Decision::Allowed,
        ));
        let post = store
            .serve(request(Method::Post), ready(Ok(facts.clone())), &broker)
            .await?;
        reach::boxes(
            results.entry("H-RCH-1").or_default(),
            rng,
            signer,
            mode,
            &fragment,
            fetched.as_ref().unwrap_or(post.body()),
            &provenance,
        )?;
        let redeemed = post.status() == 200 && post.body().as_slice() == ciphertext
            && store.redemption_receipt(link, 1).await?.is_some_and(|receipt|
                receipt.verify(&broker_key.verifying_key()).is_ok()
                && receipt.statement.kind() == ReceiptKind::LinkRedeemed
                && matches!(receipt.statement.subject(), ReceiptSubject::Link {link: id, ..} if *id == link));
        results.entry("H-LNK-1").or_default().push(check(
            &format!("{mode:?} GETs leave the first redemption to POST"),
            prefetched && untouched && redeemed,
        ));
        if !once {
            // The first POST precedes revocation. The next has begun lookup when the
            // authority commits. Its previously valid facts must not reopen the link.
            let race = results.entry("H-RACE-6").or_default();
            race.push(check(
                "redemption committed first keeps its receipt",
                redeemed && store.inspect(link).await?.state(now) == State::Live,
            ));
            let backup = directory.path().join("before-revocation.db");
            rusqlite::Connection::open(&path)
                .and_then(|db| db.backup("main", &backup, None::<fn(rusqlite::backup::Progress)>))
                .map_err(|_| Error::Worker)?;
            let stale = facts.clone();
            let losing = store
                .serve(
                    request(Method::Post),
                    async {
                        store.revoke(link, true, false).await?;
                        Ok(stale)
                    },
                    &broker,
                )
                .await?;
            race.push(check(
                "revocation committed during lookup stops redemption",
                losing.status() == 404,
            ));
            // Serving the live backup must first replay the later tombstone.
            let earlier = SqlitePrimaryStore::open(&backup)?;
            let restored = LinkStore {
                primary: &earlier,
                ..store
            };
            let response = restored
                .serve(request(Method::Post), ready(Ok(facts.clone())), &broker)
                .await?;
            let gone = restored.inspect(link).await?;
            results.entry("H-REST-1").or_default().push(check(
                "link revocation stops redemption after rollback",
                redeemed
                    && response.status() == 404
                    && gone.state(now) == State::Revoked
                    && !gone.ciphertext_present()
                    && gone.redemptions() == 1,
            ));
        }
        let expected = if once {
            State::Consumed
        } else {
            State::Revoked
        };
        let after = store.inspect(link).await?;
        let mut closed = after.state(now) == expected
            && !after.ciphertext_present()
            && after.redemptions() == 1
            && store.redemption_receipt(link, 1).await?.is_some()
            && store.redemption_receipt(link, 2).await?.is_none();
        for method in [Method::Get, Method::Post] {
            closed &= store
                .serve(request(method), ready(Ok(facts.clone())), &broker)
                .await?
                .status()
                == 404;
        }
        results
            .entry(if once { "H-LNK-1" } else { "H-RACE-6" })
            .or_default()
            .push(check(
                &format!("{expected:?} link stops serving and redeeming"),
                closed,
            ));
    }
    Ok(())
}
