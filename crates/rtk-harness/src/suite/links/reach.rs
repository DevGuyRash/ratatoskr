//! §§13, 17.4 and 21.2. Scripted URL-only, header-capable and local-decryption clients.
use super::*;
use rtk_links::{
    GatewayDeclaration,
    deposits::DepositResult,
    dropbox,
    gateway::GatewayStore,
    machine::{DropReceiver, GatewayCredential, NamedGateway},
    pages,
    queue::{Admission, PostResult, Posting, Standing},
    serving::GatewayRead,
};
use rtk_proto::{Admitter, DeviceCertificate, EvidenceEvent};
use rtk_types::{ClientClass, KeyCustody};
use zeroize::Zeroizing;

type Store<'a> = LinkStore<'a, SqlitePrimaryStore, SqliteJournalStore>;

fn certificate(signer: &SigningKey, now: Timestamp) -> DeviceCertificate {
    DeviceCertificate {
        principal: p(1),
        device: d(1),
        device_key: signer.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::Device(d(1)),
        issued_at: now,
    }
}

pub(super) fn boxes(
    checks: &mut Checks,
    rng: &mut SeededRng,
    signer: &SigningKey,
    mode: RetrievalMode,
    fragment: &Fragment,
    post: &[u8],
    provenance: &linkbox::Provenance,
) -> Result<(), Error> {
    let now = provenance.created_at;

    let cert = certificate(signer, now);
    let link = provenance.link;
    let opened = linkbox::open(post, fragment, None, &cert, link)?;
    checks.push(check(
        if mode == RetrievalMode::Repeatable {
            crate::coverage::R2_REPEATABLE
        } else {
            "R2 Once L1 verifies creator and content digest before release"
        },
        opened.content.as_slice() == b"snapshot"
            && opened.provenance.statement.content_digest == rtk_crypto::sha256(b"snapshot")
            && opened.provenance.verify(&cert.device_key).is_ok()
            && linkbox::open(&post[..post.len() / 2], fragment, None, &cert, link).is_err(),
    ));
    if mode == RetrievalMode::Once {
        let pass = rtk_crypto::Passphrase::generate(rng, 128)?;
        let params = rtk_crypto::Argon2Params {
            memory_kib: 65536,
            ..rtk_crypto::Argon2Params::DEFAULT
        };
        let mut provenance = opened.provenance.statement;
        provenance.level = LinkLevel::L2;
        let ciphertext = linkbox::seal(
            fragment,
            Some((&pass, params)),
            provenance,
            b"both factors",
            signer,
            rng,
        )?;
        checks.push(check(
            crate::coverage::R2_PASSPHRASE,
            linkbox::open(&ciphertext, fragment, None, &cert, link).is_err()
                && linkbox::open(&ciphertext, fragment, Some(&pass), &cert, link)?
                    .content
                    .as_slice()
                    == b"both factors"
                && linkbox::parse_passphrase_header(
                    format!(
                        "rtk-linkbox-pw/1 argon2id m=65536 t=99999 p=1 s={}",
                        "00".repeat(16)
                    )
                    .as_bytes(),
                )
                .is_err(),
        ));
    }
    Ok(())
}

fn attempt(n: u8, now: Timestamp) -> AttemptRecord {
    AttemptRecord {
        attempt_id: AttemptId::from_bytes([n; 16]),
        effect_id: EffectId::from_bytes([n; 32]),
        request_id: RequestId::from_bytes([n; 16]),
        claim_generation: Generation(1),
        effect_class: EffectClass::E1,
        executor: d(1),
        time: now,
        disclosure_ref: None,
        args_commitment: ArgsCommitment([0; 32]),
    }
}
/// What the receiving endpoint does with a deposit that waits for it: open it, and accept it.
async fn take(
    store: &Store<'_>,
    broker: &BrokerSigner<'_>,
    id: [u8; 32],
    receiver: &age::x25519::Identity,
    facts: &ActionFacts,
    signer: &SigningKey,
) -> Result<u32, Error> {
    let certificate = certificate(signer, store.clock.now());
    let head = store
        .waiting_deposits(certificate.principal)
        .await?
        .into_iter()
        .find(|head| head.id == id)
        .ok_or(Error::Malformed)?;
    let task = store
        .waiting_deposit(certificate.principal, head.link, id)
        .await?;
    task.deposit.open_external(&task.declaration, receiver)?;
    let acceptance = Signed::sign(
        dropbox::DepositAcceptance::of(&task.deposit, &certificate)?,
        signer,
    )?;
    match store
        .accept_deposit(id, acceptance, certificate, facts, broker)
        .await?
    {
        DepositResult::Redeemed { redemption, .. } => Ok(redemption),
        DepositResult::Refused(outcome) => {
            Err(rtk_links::Error::new(outcome, "deposit refused").into())
        }
    }
}

/// Exercise §13.6 creation through both the advisory and the live preparation
/// path. The last millisecond applies to requested lifetime, not redemption.
fn reader_policy(
    checks: &mut Checks,
    now: Timestamp,
    spec: &CreateSpec,
    authority: &CreationAuthority,
) -> Result<(), Error> {
    use rtk_explain::preflight::{ActionKind, Decision};
    use rtk_policy::LinkRequest;
    use rtk_types::Param;
    let registry = OperationRegistry::core();
    for (level, lifetime, days, allowed) in [
        (
            LinkLevel::L0,
            Param::LinkL0Lifetime,
            365,
            [true, true, true],
        ),
        (
            LinkLevel::L1,
            Param::LinkL1Lifetime,
            30,
            [false, false, true],
        ),
        (
            LinkLevel::L2,
            Param::LinkL2Lifetime,
            30,
            [false, false, true],
        ),
        (LinkLevel::L3, Param::LinkL3Lifetime, 1, [false, true, true]),
    ] {
        let deadline = now.saturating_add(DurationMs::from_days(days));
        for (reader, can_open) in [ReachClass::R0, ReachClass::R1, ReachClass::R2]
            .into_iter()
            .zip(allowed)
        {
            let mut create = spec.clone();
            create.reader = reader;
            create.level = level;
            create.expiry = Some(deadline);
            create.mode = Some(RetrievalMode::Repeatable);
            if level != LinkLevel::L0 {
                create.admission_key = None;
            }
            if level == LinkLevel::L3 {
                create.gateway = Some(NamedGateway {
                    principal: p(4),
                    origin: "https://gateway.example".into(),
                    declaration: gateway_declaration(),
                });
            }
            let preview = |create: &CreateSpec| {
                super::super::preflight::preview(
                    now,
                    ActionKind::Link(LinkRequest {
                        level,
                        reader,
                        now,
                        expiry: create.expiry,
                        author_allows: true,
                        retrieval: create.mode.unwrap_or(RetrievalMode::Repeatable),
                        gateway: create.gateway.as_ref().map(|g| g.declaration.clone()),
                        ..Default::default()
                    }),
                    None,
                )
            };
            let attempt = |create: &CreateSpec| {
                prepare(create.clone(), authority, now, &registry)
                    .map(|_| ())
                    .map_err(|e| e.outcome())
            };
            let expected = if can_open {
                Ok(())
            } else {
                Err(Outcome::UnsupportedForReachClass)
            };
            let action = if can_open {
                Decision::Allowed
            } else {
                Decision::Refused(Outcome::UnsupportedForReachClass)
            };
            let report = preview(&create)?;
            let mut passed = report.action == action && attempt(&create) == expected;
            if can_open && level == LinkLevel::L3 {
                passed &= report.link.is_some_and(|link| {
                    link.result.is_ok_and(|d| {
                        matches!(d.verdict, rtk_policy::LinkVerdict::LabeledDowngrade(_))
                            && d.label.as_deref() == Some("transparent")
                    })
                });
            }
            if level != LinkLevel::L0 {
                create.mode = Some(RetrievalMode::Once);
                passed &= preview(&create)?.action == action && attempt(&create) == expected;
            }
            create.expiry = Some(deadline.saturating_add(DurationMs::from_millis(1)));
            let refusal = Outcome::BoundViolated {
                parameter: lifetime,
            };
            checks.push(check(
                &crate::coverage::reader_check(level, reader),
                passed
                    && attempt(&create) == Err(refusal.clone())
                    && preview(&create)?.action == Decision::Refused(refusal),
            ));
        }
    }
    Ok(())
}

pub(in crate::suite) fn gateway_declaration() -> GatewayDeclaration {
    GatewayDeclaration {
        operator: Some("operator".into()),
        infrastructure: Some("operator infrastructure".into()),
        host_independent: false,
    }
}

pub(super) async fn run(
    checks: &mut Checks,
    rng: &mut SeededRng,
    signer: &SigningKey,
    store: &Store<'_>,
    broker: &BrokerSigner<'_>,
    facts: &ActionFacts,
    mut spec: CreateSpec,
) -> Result<(), Error> {
    let now = store.clock.now();
    let key = EffectKey::generate(rng);
    let registry = OperationRegistry::core();
    let digest = rtk_proto::ApprovalScope::Resolved(vec![]).digest()?;
    let authority = CreationAuthority {
        rights: [
            Right::new("link:create:*")?,
            Right::new("declassify")?,
            Right::new("invite")?,
        ]
        .into(),
        level_enabled: true,
        creator_active: true,
        creator_revocation_ids: vec![signer.verifying_key().to_bytes().to_vec()],
        source_label: ConfidentialityLabel::Sealed,
        ceiling_at: None,
        locked: false,
        gateway_accepted: true,
        approval_required: false,
        approved_scope: Some(digest),
        confirmed_scope: Some(digest),
    };
    let request = super::request();
    let mut claims = rtk_delivery::ClaimCoordinator::new(request);
    claims.set_quorum(rtk_delivery::QuorumStatus::Established);
    let claim = claims.acquire(d(1), now, DurationMs::from_secs(30))?;
    checks.push(check(
        "R1 can return a result only as the current claim holder",
        claims.check(d(1), claim.claim_generation, now).is_ok()
            && refused(
                claims.check(d(2), claim.claim_generation, now),
                Outcome::Fenced,
            ),
    ));
    let gateway_id = p(4);
    let gateway_cert = DeviceCertificate {
        principal: gateway_id,
        ..certificate(signer, now)
    };
    let receiver = age::x25519::Identity::generate();
    let uri = http::Uri::from_static("/r/opaque");
    let page = pages::serve_locator(&http::Method::GET, &uri).ok_or(Error::Malformed)?;
    let upgrade = |bytes: &[u8]| {
        std::str::from_utf8(bytes)
            .is_ok_and(|t| t.contains("header-capable HTTP tool") && t.contains("Once needs POST."))
    };
    let url = PublicLinkUrl::new(rtk_net::Origin::parse("https://gateway.example")?, spec.id)?;
    let denied =
        rtk_net::NetworkPolicy::default().validate(url.destination()?, &[[10, 0, 0, 1].into()]);
    checks.push(check(
        "R0 loses no content to a stripped fragment and stops on domain refusal",
        OpenUrl::parse(url.as_str()).is_err() && denied.is_err(),
    ));
    for reader in [ReachClass::R0, ReachClass::R1, ReachClass::R2] {
        let mut locator = spec.clone();
        locator.reader = reader;
        locator.id = new_link_id(rng);
        locator.level = LinkLevel::L0;
        locator.mode = None;
        locator.ledger = rtk_links::machine::handle_ledger(locator.id);
        locator.admission_key = Some(rtk_crypto::X25519Secret::generate(rng).public_key());
        if reader == ReachClass::R0 {
            reader_policy(checks, now, &locator, &authority)?;
        }
        let plan = prepare(locator.clone(), &authority, now, &registry)?;
        let create = NewLink::new(plan.activate_handle()?, None, None)?
            .into_handle_request(vec![1], signer)?;
        store
            .create_handle(create, certificate(signer, now), &broker.compute)
            .await?;
        let mut public_facts = facts.clone();
        public_facts.admission_key = locator.admission_key;
        let fetch = async |method| {
            store
                .serve(
                    ServeRequest {
                        link: locator.id,
                        method,
                        authorization: None,
                        gateway: None,
                        ip: IpClass::Public,
                    },
                    ready(Ok(public_facts.clone())),
                    broker,
                )
                .await
        };
        let instructions = fetch(Method::Get).await?;
        checks.push(check(
            match reader {
                ReachClass::R0 => crate::coverage::R0_LOCATOR,
                ReachClass::R1 => "R1 receives only L0 instructions on repeated GETs",
                _ => "R2 receives only L0 instructions on repeated GETs",
            },
            page.status() == 200
                && page.headers()["cache-control"] == "no-store"
                && String::from_utf8_lossy(page.body()).contains("rtk open")
                && instructions.status() == 200
                && upgrade(instructions.body())
                && instructions
                    .body()
                    .get(..32)
                    .is_some_and(|short| !upgrade(short))
                && fetch(Method::Get).await?.body() == instructions.body()
                && store.inspect(locator.id).await?.redemptions() == 0
                && instructions.headers()["cache-control"] == "no-store"
                && !pages::supports(ReachClass::R0, LinkLevel::L0, LinkVerb::Post),
        ));
    }
    for (n, level, verb, mode) in [
        (
            31,
            LinkLevel::L3,
            LinkVerb::View,
            Some(RetrievalMode::Repeatable),
        ),
        (32, LinkLevel::L3, LinkVerb::View, Some(RetrievalMode::Once)),
        (33, LinkLevel::L3, LinkVerb::Post, None),
        (34, LinkLevel::L1, LinkVerb::Post, None),
        (
            35,
            LinkLevel::L3,
            LinkVerb::View,
            Some(RetrievalMode::Repeatable),
        ),
    ] {
        let link = new_link_id(rng);
        spec.id = link;
        spec.ledger = LedgerId([n; 16]);
        spec.level = level;
        spec.reader = if n == 35 || level == LinkLevel::L1 {
            ReachClass::R2
        } else {
            ReachClass::R1
        };
        spec.verb = verb;
        spec.mode = mode;
        spec.gateway = (level == LinkLevel::L3).then(|| NamedGateway {
            principal: gateway_id,
            origin: "https://gateway.example".into(),
            declaration: gateway_declaration(),
        });
        spec.receiver = (verb == LinkVerb::Post).then(|| DropReceiver {
            principal: p(1),
            age_recipient: receiver.to_public().to_string(),
            secret: false,
        });
        spec.sources.clear();
        let secret = MessageRef {
            seq: Seq(2),
            header_digest: HeaderDigest::from_bytes([2; 32]),
            ..message()
        };
        if level == LinkLevel::L3 && verb == LinkVerb::View {
            for (source, kind, allowed) in [
                (message(), rtk_types::Kind::Text, true),
                (secret, rtk_types::Kind::Secret, false),
            ] {
                spec.sources.push(rtk_links::machine::SnapshotSource {
                    message: source,
                    kind,
                    derivative_allowed: allowed,
                    per_principal_burn: false,
                    burn_at: None,
                    ceiling_at: None,
                });
            }
        }
        let plan = prepare(spec.clone(), &authority, now, &registry)?;
        let mut ledger = DisclosureLedger::new(space());
        let event = plan.disclosure_event(attempt(n, now), &key, signer)?;
        ledger.replay_for_exported_object(
            event,
            rtk_labels::ledger::ExportedObjectId::Link(link),
            Seq(1),
            &mut LabelHistory::new(),
        )?;
        let live = plan.activate(&ledger, &key, now)?;
        let decl = live.declaration().clone();
        let serve = |method, authorization| ServeRequest {
            link,
            method,
            authorization,
            gateway: None,
            ip: IpClass::Public,
        };
        if level == LinkLevel::L1 {
            let fragment = Fragment::generate(url.origin().clone());
            let descriptor = dropbox::seal_box(&decl, &fragment, None, signer, rng)?;
            store
                .create(NewLink::dropbox(live, descriptor)?, vec![n])
                .await?;
            let get = store
                .serve(serve(Method::Get, None), ready(Ok(facts.clone())), broker)
                .await?;
            let opened =
                dropbox::open_box(get.body(), &fragment, None, &certificate(signer, now), link)?;
            let deposit = opened.seal_external(b"drop from R2")?;
            let posted = store
                .post_deposit(
                    Posting {
                        deposit: deposit.clone(),
                        authorization: None,
                        introduction: None,
                    },
                    Admission::Bearer {
                        credential: &opened.credential,
                        depositor_stands: true,
                    },
                    IpClass::Public,
                    &facts,
                    broker,
                )
                .await?;
            let PostResult::Stands(id, _) = posted else {
                return Err(Error::Malformed);
            };
            let redemption = take(store, broker, id, &receiver, &facts, signer).await?;
            checks.push(check(
                "R2 verifies drop-box provenance and deposits a sealed message",
                redemption == 1
                    && deposit.open_external(&decl, &receiver)?.as_slice() == b"drop from R2"
                    && store.inspect(link).await?.redemptions() == 1,
            ));
            continue;
        }
        let credential = GatewayCredential::generate(rng);
        let header = credential.authorization();
        let other =
            prepare(spec.clone(), &authority, now, &registry)?.activate(&ledger, &key, now)?;
        store
            .create(
                NewLink::new(live, None, Some(credential.verifier()))?,
                vec![n],
            )
            .await?;
        let scratch = tempfile::tempdir().map_err(|_| Error::Worker)?;
        let database = scratch.path().join("gateway.db");
        let gateway = GatewayStore::new(
            rtk_store::EndpointStore::open(&database)?,
            NewLink::new(other, None, Some(credential.verifier()))?,
            gateway_id,
            broker.key.verifying_key(),
        )?;
        if verb == LinkVerb::View {
            let lid = LedgerId([n + 60; 16]);
            let body = Zeroizing::new(br#"{"text":"gateway-only text"}"#.to_vec());
            let intent = GatewayRead::disclosure_event(
                &decl,
                &body,
                lid,
                attempt(n + 60, now),
                &key,
                signer,
            )?;
            ledger.replay(
                EvidenceEvent::Attempt(Box::new(intent)),
                Seq(2),
                &mut LabelHistory::new(),
            )?;
            let retry_lid = LedgerId([n + 70; 16]);
            let retry = GatewayRead::disclosure_event(
                &decl,
                &body,
                retry_lid,
                attempt(n + 70, now),
                &key,
                signer,
            )?;
            ledger.replay(
                EvidenceEvent::Attempt(Box::new(retry)),
                Seq(3),
                &mut LabelHistory::new(),
            )?;
            let read = async |gateway: &GatewayStore, method, auth, lid, current: &ActionFacts| {
                gateway
                    .serve(
                        serve(method, auth),
                        ready(Ok(current.clone())),
                        || {
                            ready(GatewayRead::authorized(
                                &decl,
                                &ledger,
                                lid,
                                body.clone(),
                                &key,
                                now,
                            ))
                        },
                        store.clock,
                        &broker.compute,
                        |claim| async {
                            store
                                .authorize_gateway(
                                    Signed::sign(claim, signer)?,
                                    gateway_cert.clone(),
                                    ready(Ok(current.clone())),
                                    broker,
                                )
                                .await
                        },
                    )
                    .await
            };
            let once = mode == Some(RetrievalMode::Once);
            let method = if once { Method::Post } else { Method::Get };
            if once {
                let instructions = read(&gateway, Method::Get, None, lid, facts).await?;
                checks.push(check(
                    "R1 once GET is instructions only",
                    upgrade(instructions.body()) && store.inspect(link).await?.redemptions() == 0,
                ));
            }
            let invalid = read(&gateway, method, None, lid, facts).await?;
            let ok = read(&gateway, method, Some(header.as_str()), lid, facts).await?;
            drop(gateway);
            // NG-12. Recover the pre-revocation backup into a different database.
            let restored_path = scratch.path().join("restored.db");
            let backup = restored_path.clone();
            tokio::task::spawn_blocking(move || {
                rusqlite::Connection::open_with_flags(
                    database,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?
                .backup("main", backup, None::<fn(rusqlite::backup::Progress)>)
            })
            .await
            .map_err(|_| Error::Worker)?
            .map_err(|_| Error::Worker)?;
            let mut delegated = rtk_policy::Delegate {
                principal: gateway_id,
                parent: spec.creator,
                class: rtk_types::DelegateClass::D1,
                token_ids: decl.creator_revocation_ids.clone(),
                active: true,
            };
            let mut revoked = facts.clone();
            revoked.revoked_capabilities.extend(delegated.teardown());
            let restored =
                prepare(spec.clone(), &authority, now, &registry)?.activate(&ledger, &key, now)?;
            let gateway = GatewayStore::new(
                rtk_store::EndpointStore::open(&restored_path)?,
                NewLink::new(restored, None, Some(credential.verifier()))?,
                gateway_id,
                broker.key.verifying_key(),
            )?;
            if !once {
                let mut inactive = facts.clone();
                inactive.delegate_authorized = delegated.active;
                let retry = async |current: &ActionFacts| {
                    read(&gateway, method, Some(header.as_str()), retry_lid, current).await
                };
                let withheld = retry(&revoked).await?;
                let stopped = retry(&inactive).await?;
                let mut snapshot = spec.clone();
                let Some(excluded) = snapshot.sources.iter_mut().find(|s| s.message == secret)
                else {
                    return Err(Error::Malformed);
                };
                excluded.derivative_allowed = true;
                checks.push(check(
                    crate::coverage::RESTORED_GATEWAY,
                    decl.skipped == [secret]
                        && decl.scope
                            == rtk_proto::ApprovalScope::Resolved(vec![(
                                message().seq,
                                message().header_digest,
                            )])
                        && refused(
                            prepare(snapshot, &authority, now, &registry),
                            Outcome::PolicyDenied,
                        )
                        && withheld.status() == 404
                        && stopped.status() == 404
                        && withheld.body() == invalid.body()
                        && stopped.body() == invalid.body(),
                ));
            }
            let duplicate = read(&gateway, method, Some(header.as_str()), lid, facts).await?;
            let retry = read(&gateway, method, Some(header.as_str()), retry_lid, facts).await?;
            let received = ok.body().get(..4).ok_or(Error::Malformed)?;
            checks.push(check(
                if spec.reader == ReachClass::R2 {
                    "R2 reads through a declared L3 gateway"
                } else {
                    crate::coverage::R1_GATEWAY
                },
                serde_json::from_slice::<serde_json::Value>(received).is_err()
                    && serde_json::from_slice::<serde_json::Value>(ok.body())
                        .is_ok_and(|v| v["text"] == "gateway-only text")
                    && if once {
                        retry.status() == 404 && store.inspect(link).await?.redemptions() == 1
                    } else {
                        retry.status() == 200
                            && retry.body().starts_with(received)
                            && retry.body() == &body
                    },
            ));
            let wrong = format!(
                "{}?credential={}",
                url.as_str(),
                header.trim_start_matches("Bearer ")
            );
            let rejected = PublicLinkUrl::parse(&wrong);
            checks.push(check(&format!("{} {method:?} authenticates only the header and withholds duplicate disclosures after truncation", spec.reader),
                invalid.status()==404 && ok.body().as_slice()==body.as_slice()
                && duplicate.status()==404 && rejected.is_err_and(|e| !format!("{e:?}").contains(header.trim_start_matches("Bearer ")))));
        } else {
            for (i, content) in [
                br#"{"id":1,"text":"post"}"#.as_slice(),
                br#"{"id":2,"reply_to":1,"text":"reply"}"#.as_slice(),
            ]
            .into_iter()
            .enumerate()
            {
                let deposit = dropbox::Deposit::seal_external(&decl, content)?;
                let request_id = RequestId::from_bytes([40 + i as u8; 16]);
                let submit = async || {
                    gateway
                        .deposit(
                            serve(Method::Post, Some(header.as_str())),
                            request_id,
                            &deposit,
                            ready(Ok(facts.clone())),
                            store.clock,
                            &broker.compute,
                            |claim| async {
                                let posted = store
                                    .post_through_gateway(
                                        Signed::sign(claim.clone(), signer)?,
                                        gateway_cert.clone(),
                                        deposit.clone(),
                                        &facts,
                                        broker,
                                    )
                                    .await?;
                                let redemption = match posted {
                                    PostResult::Stands(
                                        _,
                                        Standing::Redeemed { redemption, .. },
                                    ) => redemption,
                                    PostResult::Refused | PostResult::InDoubt => {
                                        return Err(rtk_links::Error::new(
                                            Outcome::NotFound,
                                            "deposit refused",
                                        ));
                                    }
                                    PostResult::Stands(id, Standing::Waiting) => {
                                        take(store, broker, id, &receiver, &facts, signer)
                                            .await
                                            .map_err(|_| {
                                                rtk_links::Error::new(
                                                    Outcome::NotFound,
                                                    "deposit not taken",
                                                )
                                            })?
                                    }
                                };
                                store.post_permit(claim, redemption, broker).await
                            },
                        )
                        .await
                };
                let first = submit().await?;
                let second = submit().await?;
                checks.push(check(
                    "R1 post and reply retry preserve one outbox item per request",
                    first == i as u32 + 1
                        && second == first
                        && store.inspect(link).await?.redemptions() == first,
                ));
            }
        }
    }
    Ok(())
}
