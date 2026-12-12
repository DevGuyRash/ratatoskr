//! Ordinary links on the broker (PRD §13.4, §13.8): creation by a journaled attempt, serving
//! over real TLS, `once` redemption, metadata, revocation and invalidation, and restart, on both
//! primary backends. The creation ledger always comes from the evidence journal the broker
//! itself holds, never from the client's copy of the attempt.
#![cfg(all(feature = "gateway-links", feature = "postgres"))]
mod common;
use common::*;
use rtk_links::{
    LinkLevel, LinkVerb, RetrievalMode,
    endpoint::{self, LinkInfo, LinkListQuery, LinkQuery, LinkRevoked},
    linkbox,
    machine::*,
    urls::Fragment,
    wire::InvalidateLink,
};
use rtk_proto::{EvidenceEvent, Frame, LedgerId, Refused, Scope, Signed};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore, SequencerLease};
use rtk_types::{DurationMs, Generation, LinkId, Outcome, Seq};
use std::collections::BTreeSet;

struct Made {
    declaration: Declaration,
    creation: Signed<rtk_links::wire::CreateRequest>,
    ciphertext: Vec<u8>,
}

/// A creator-signed link of `level` with `mode`, whose attempt is appended to the space's
/// evidence journal exactly as the endpoint's EffectRunner would.
#[allow(clippy::too_many_arguments)]
async fn make<P, J>(
    primary: &P,
    evidence: &J,
    space: rtk_types::SpaceId,
    id: &Identity,
    broker: &TestBroker,
    level: LinkLevel,
    mode: RetrievalMode,
    journal: bool,
) -> Made
where
    P: PrimaryStore + JournalApplier,
    J: JournalStore,
{
    let _ = primary;
    let now = common::now();
    let spec = CreateSpec {
        id: LinkId::from_bytes(random16()),
        creator: id.principal,
        device: id.device,
        space,
        ledger: LedgerId::from_bytes(random16()),
        level,
        verb: LinkVerb::View,
        mode: Some(mode),
        expiry: Some(now.saturating_add(DurationMs::from_mins(5))),
        uses: None,
        sources: vec![SnapshotSource {
            message: rtk_types::MessageRef {
                space,
                seq: Seq(1),
                header_digest: rtk_types::HeaderDigest::from_bytes([3; 32]),
            },
            kind: rtk_types::Kind::Text,
            derivative_allowed: true,
            per_principal_burn: false,
            burn_at: None,
            ceiling_at: None,
        }],
        gateway: None,
        shortener: None,
        approve_on_redeem: false,
        join_target: None,
        guest_threads: BTreeSet::new(),
        enrollment_org: None,
        receiver: None,
        reader: rtk_types::ReachClass::R2,
        admission_key: None,
    };
    let rights = [format!("link:create:{level:?}"), "declassify".into()]
        .into_iter()
        .map(|r| rtk_policy::Right::new(r).unwrap())
        .collect();
    let plan = prepare(
        spec,
        &CreationAuthority {
            rights,
            level_enabled: true,
            creator_active: true,
            creator_revocation_ids: vec![vec![1]],
            source_label: rtk_types::ConfidentialityLabel::Sealed,
            ceiling_at: None,
            locked: false,
            gateway_accepted: false,
            approval_required: false,
            approved_scope: None,
            confirmed_scope: None,
        },
        now,
        &rtk_policy::OperationRegistry::core(),
    )
    .unwrap();
    let declaration = plan.declaration().clone();
    let key = rtk_crypto::EffectKey::generate(&mut rtk_crypto::OsRng);
    let attempt = rtk_proto::AttemptRecord {
        attempt_id: rtk_types::AttemptId::from_bytes(random16()),
        effect_id: rtk_types::EffectId::from_bytes(rtk_crypto::sha256(&random16())),
        request_id: rtk_types::RequestId::from_bytes(random16()),
        claim_generation: Generation(1),
        effect_class: rtk_types::EffectClass::E2,
        executor: id.device,
        time: now,
        disclosure_ref: None,
        args_commitment: rtk_proto::ArgsCommitment([0; 32]),
    };
    let event = plan.disclosure_event(attempt, &key, &id.key).unwrap();
    let journal_event = EvidenceEvent::Attempt(Box::new(event.clone()));
    let scope = Scope::Space(space);
    let head = evidence.head(scope).await.unwrap();
    let position = if journal {
        evidence
            .append_cas(
                scope,
                head.position + 1,
                SequencerLease::new(Generation(1), broker.id),
                head.hash,
                journal_event.dedup_key().unwrap(),
                journal_event.to_body().unwrap(),
            )
            .await
            .unwrap();
        head.position + 1
    } else {
        head.position + 1
    };
    let mut ledger = rtk_labels::DisclosureLedger::new(space);
    ledger
        .replay_for_exported_object(
            event.clone(),
            rtk_labels::ledger::ExportedObjectId::Link(plan.declaration().link),
            Seq(position),
            &mut rtk_labels::LabelHistory::new(),
        )
        .unwrap();
    let fragment = Fragment::generate(rtk_net::Origin::parse("https://localhost").unwrap());
    let ciphertext = linkbox::seal(
        &fragment,
        None,
        linkbox::Provenance {
            link: declaration.link,
            creator: id.principal,
            device: id.device,
            created_at: now,
            source_label: rtk_types::ConfidentialityLabel::Sealed,
            level,
            content_digest: [0; 32],
        },
        b"a snapshot",
        &id.key,
        &mut rtk_crypto::OsRng,
    )
    .unwrap();
    let row = NewLink::new(
        plan.activate(&ledger, &key, now).unwrap(),
        Some(ciphertext.clone()),
        None,
    )
    .unwrap();
    let creation = row.into_request(vec![1, 2, 3], event, &id.key).unwrap();
    Made {
        declaration,
        creation,
        ciphertext,
    }
}

fn frame(client: &mut Client, level: LinkLevel, op: &str, body: Vec<u8>) -> Frame {
    client.corr_frame(Frame {
        cap: endpoint::capability(level).parse().unwrap(),
        op: op.into(),
        corr: 0,
        body,
    })
}

async fn call<T: serde::de::DeserializeOwned + serde::Serialize>(
    client: &mut Client,
    level: LinkLevel,
    op: &str,
    body: Vec<u8>,
) -> Result<T, Outcome> {
    let request = frame(client, level, op, body);
    let reply = client.call_frame(request).await;
    if reply.is::<Refused>() {
        return Err(reply.open::<Refused>().unwrap().outcome);
    }
    Ok(rtk_codec::from_slice(&reply.body).unwrap())
}

fn url(link: LinkId) -> String {
    format!("/l/{}", data_encoding::BASE32_NOPAD.encode(link.as_bytes()))
}

async fn lifecycle(env: Env) {
    let broker = env.start(Start::default()).await;
    let identity = env.org.identity();
    let offers: Vec<rtk_types::CapabilityId> =
        ["link.l1", "link.l2"].map(|c| c.parse().unwrap()).to_vec();
    let mut client = Client::connect_offering(broker.addr, &env.ca, &identity, &offers).await;
    let space = create_space(&mut client).await;
    let stores = Stores::main(&env);
    let (repeatable, once, unjournaled) = match env.backend {
        Backend::Sqlite => {
            let primary = rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap();
            let evidence = rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap();
            evidence
                .advance_generation(Scope::Space(space), Generation(1), broker.id)
                .await
                .unwrap();
            let a = make(
                &primary,
                &evidence,
                space,
                &identity,
                &broker,
                LinkLevel::L1,
                RetrievalMode::Repeatable,
                true,
            )
            .await;
            let b = make(
                &primary,
                &evidence,
                space,
                &identity,
                &broker,
                LinkLevel::L1,
                RetrievalMode::Once,
                true,
            )
            .await;
            let c = make(
                &primary,
                &evidence,
                space,
                &identity,
                &broker,
                LinkLevel::L1,
                RetrievalMode::Repeatable,
                false,
            )
            .await;
            (a, b, c)
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let primary =
                rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 8))
                    .await
                    .unwrap();
            let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                pg.pool(&stores.evidence, 8),
                &primary,
            )
            .await
            .unwrap();
            evidence
                .advance_generation(Scope::Space(space), Generation(1), broker.id)
                .await
                .unwrap();
            let a = make(
                &primary,
                &evidence,
                space,
                &identity,
                &broker,
                LinkLevel::L1,
                RetrievalMode::Repeatable,
                true,
            )
            .await;
            let b = make(
                &primary,
                &evidence,
                space,
                &identity,
                &broker,
                LinkLevel::L1,
                RetrievalMode::Once,
                true,
            )
            .await;
            let c = make(
                &primary,
                &evidence,
                space,
                &identity,
                &broker,
                LinkLevel::L1,
                RetrievalMode::Repeatable,
                false,
            )
            .await;
            (a, b, c)
        }
    };

    // A creation whose attempt the evidence journal never held is refused: the client's own
    // copy of the attempt is not write-before-effect.
    let refused = call::<LinkId>(
        &mut client,
        LinkLevel::L1,
        endpoint::CREATE,
        rtk_codec::to_vec(&unjournaled.creation).unwrap(),
    )
    .await;
    assert_eq!(refused.unwrap_err(), Outcome::JournalUnavailable);
    let https = Https::new(broker.addr, &env.ca);
    assert_eq!(
        https
            .request("GET", &url(unjournaled.declaration.link), Vec::new(), &[])
            .await
            .status,
        404
    );

    // A creation under the wrong capability names no level the session negotiated for it.
    let wrong = call::<LinkId>(
        &mut client,
        LinkLevel::L2,
        endpoint::CREATE,
        rtk_codec::to_vec(&repeatable.creation).unwrap(),
    )
    .await;
    assert!(wrong.is_err());

    for made in [&repeatable, &once] {
        let created = call::<LinkId>(
            &mut client,
            LinkLevel::L1,
            endpoint::CREATE,
            rtk_codec::to_vec(&made.creation).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(created, made.declaration.link);
        // Creation is idempotent: the identical request answers the same link.
        let again = call::<LinkId>(
            &mut client,
            LinkLevel::L1,
            endpoint::CREATE,
            rtk_codec::to_vec(&made.creation).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(again, made.declaration.link);
    }

    // A repeatable box is served by GET without consuming anything (§13.4).
    for _ in 0..2 {
        let reply = https
            .request("GET", &url(repeatable.declaration.link), Vec::new(), &[])
            .await;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, repeatable.ciphertext);
        assert_eq!(reply.headers["referrer-policy"], "no-referrer");
        assert_eq!(reply.headers["x-robots-tag"], "noindex");
        assert_eq!(reply.headers["cache-control"], "no-store");
        assert!(reply.headers.get("set-cookie").is_none());
        assert!(reply.headers.get("location").is_none());
    }
    let info: LinkInfo = call(
        &mut client,
        LinkLevel::L1,
        endpoint::GET,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkQuery {
                    space,
                    link: repeatable.declaration.link,
                },
                &identity.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(info.declaration, repeatable.declaration);
    assert_eq!(info.fetches, 2);
    assert_eq!(info.state, State::Live);
    assert_eq!(info.redemptions, 0);
    assert_eq!(
        info.ip_classes.get(&IpClass::Private),
        Some(&2),
        "only a coarse class of the loopback caller is recorded"
    );

    // A once box answers a GET with instructions and consumes only on the first POST.
    let instructions = https
        .request("GET", &url(once.declaration.link), Vec::new(), &[])
        .await;
    assert_eq!(instructions.status, 200);
    assert_ne!(instructions.body, once.ciphertext);
    let first = https
        .request("POST", &url(once.declaration.link), Vec::new(), &[])
        .await;
    assert_eq!(first.status, 200);
    assert_eq!(first.body, once.ciphertext);
    let second = https
        .request("POST", &url(once.declaration.link), Vec::new(), &[])
        .await;
    let unknown = https
        .request(
            "POST",
            &url(LinkId::from_bytes(random16())),
            Vec::new(),
            &[],
        )
        .await;
    assert_eq!(second.status, 404);
    assert_eq!(second.status, unknown.status);
    assert_eq!(second.body, unknown.body);
    assert_eq!(
        second.headers.get("content-type"),
        unknown.headers.get("content-type")
    );

    // Both are listed, in ID order, with their states.
    let list: Vec<LinkInfo> = call(
        &mut client,
        LinkLevel::L1,
        endpoint::LIST,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkListQuery {
                    space,
                    after: None,
                    limit: 10,
                },
                &identity.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(list.len(), 2);
    let consumed = list
        .iter()
        .find(|info| info.declaration.link == once.declaration.link)
        .unwrap();
    assert_eq!(consumed.state, State::Consumed);
    assert_eq!(consumed.redemptions, 1);
    assert!(!consumed.ciphertext_present);

    // A non-member sees nothing of the space's links (§13.9).
    let stranger = env.org.identity();
    let mut outsider = Client::connect_offering(broker.addr, &env.ca, &stranger, &offers).await;
    let hidden = call::<LinkInfo>(
        &mut outsider,
        LinkLevel::L1,
        endpoint::GET,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkQuery {
                    space,
                    link: repeatable.declaration.link,
                },
                &stranger.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await;
    assert_eq!(hidden.unwrap_err(), Outcome::NotFound);
    let revoked_by_outsider = call::<LinkRevoked>(
        &mut outsider,
        LinkLevel::L1,
        endpoint::REVOKE,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkQuery {
                    space,
                    link: repeatable.declaration.link,
                },
                &stranger.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await;
    assert_eq!(revoked_by_outsider.unwrap_err(), Outcome::NotFound);
    assert_eq!(
        https
            .request("GET", &url(repeatable.declaration.link), Vec::new(), &[])
            .await
            .status,
        200,
        "an outsider's revocation attempt changed nothing"
    );
    outsider.close().await;

    // The creator revokes journal-first; serving ends at once and stays ended after a restart.
    let revoked: LinkRevoked = call(
        &mut client,
        LinkLevel::L1,
        endpoint::REVOKE,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkQuery {
                    space,
                    link: repeatable.declaration.link,
                },
                &identity.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(revoked.position > 0);
    let gone = https
        .request("GET", &url(repeatable.declaration.link), Vec::new(), &[])
        .await;
    assert_eq!(gone.status, 404);
    assert_eq!(gone.body, unknown.body);
    // Revoking again is refused: a link that has ended cannot end twice.
    let twice = call::<LinkRevoked>(
        &mut client,
        LinkLevel::L1,
        endpoint::REVOKE,
        rtk_codec::to_vec(
            &Signed::sign(
                LinkQuery {
                    space,
                    link: repeatable.declaration.link,
                },
                &identity.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await;
    assert!(twice.is_err());

    // The creator endpoint ends serving after a burn, a tightening or loss of authority.
    let more = {
        let stores = Stores::main(&env);
        match env.backend {
            Backend::Sqlite => {
                let primary =
                    rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap();
                let evidence =
                    rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap();
                make(
                    &primary,
                    &evidence,
                    space,
                    &identity,
                    &broker,
                    LinkLevel::L1,
                    RetrievalMode::Repeatable,
                    true,
                )
                .await
            }
            Backend::Postgres => {
                let pg = env.pg.as_ref().unwrap();
                let primary =
                    rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 8))
                        .await
                        .unwrap();
                let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                    pg.pool(&stores.evidence, 8),
                    &primary,
                )
                .await
                .unwrap();
                make(
                    &primary,
                    &evidence,
                    space,
                    &identity,
                    &broker,
                    LinkLevel::L1,
                    RetrievalMode::Repeatable,
                    true,
                )
                .await
            }
        }
    };
    call::<LinkId>(
        &mut client,
        LinkLevel::L1,
        endpoint::CREATE,
        rtk_codec::to_vec(&more.creation).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        https
            .request("GET", &url(more.declaration.link), Vec::new(), &[])
            .await
            .status,
        200
    );
    call::<LinkRevoked>(
        &mut client,
        LinkLevel::L1,
        endpoint::INVALIDATE,
        rtk_codec::to_vec(
            &Signed::sign(
                InvalidateLink {
                    link: more.declaration.link,
                    space,
                    device: identity.device,
                    cause: rtk_links::wire::InvalidationCause::Burn,
                },
                &identity.key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        https
            .request("GET", &url(more.declaration.link), Vec::new(), &[])
            .await
            .status,
        404
    );
    let live = {
        let stores = Stores::main(&env);
        match env.backend {
            Backend::Sqlite => {
                let primary =
                    rtk_store::SqlitePrimaryStore::open(env.path(&stores.primary)).unwrap();
                let evidence =
                    rtk_store::SqliteJournalStore::open(env.path(&stores.evidence)).unwrap();
                make(
                    &primary,
                    &evidence,
                    space,
                    &identity,
                    &broker,
                    LinkLevel::L1,
                    RetrievalMode::Repeatable,
                    true,
                )
                .await
            }
            Backend::Postgres => {
                let pg = env.pg.as_ref().unwrap();
                let primary =
                    rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 8))
                        .await
                        .unwrap();
                let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                    pg.pool(&stores.evidence, 8),
                    &primary,
                )
                .await
                .unwrap();
                make(
                    &primary,
                    &evidence,
                    space,
                    &identity,
                    &broker,
                    LinkLevel::L1,
                    RetrievalMode::Repeatable,
                    true,
                )
                .await
            }
        }
    };
    call::<LinkId>(
        &mut client,
        LinkLevel::L1,
        endpoint::CREATE,
        rtk_codec::to_vec(&live.creation).unwrap(),
    )
    .await
    .unwrap();
    client.close().await;
    broker.stop().await;

    let broker = env.start(Start::default()).await;
    let https = Https::new(broker.addr, &env.ca);
    let served = https
        .request("GET", &url(live.declaration.link), Vec::new(), &[])
        .await;
    assert_eq!(served.status, 200, "a live link survives a restart");
    assert_eq!(served.body, live.ciphertext);
    for ended in [&repeatable, &once, &more] {
        let reply = https
            .request("GET", &url(ended.declaration.link), Vec::new(), &[])
            .await;
        assert_eq!(reply.status, 404, "ended links stay ended after a restart");
    }
    broker.stop().await;
}

on_both! {
    ordinary_links_are_created_served_redeemed_listed_revoked_and_invalidated => lifecycle;
}
