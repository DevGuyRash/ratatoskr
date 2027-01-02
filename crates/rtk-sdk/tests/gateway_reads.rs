//! §17.4/D2: plaintext leaves only after current authority, burn and consent checks and
//! a durable disclosure. The same public endpoint APIs are exercised on both broker stores.
#![cfg(feature = "gateway")]
mod common;
#[path = "common/damage.rs"]
mod damage;
use common::{Member, Pki, WAIT};
use rtk_policy::{CapabilityToken, Right, SpaceTemplate};
use rtk_proto::{DerivativeValue, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose, DelegateContext, GatewayRecipients, SpaceKind};
use rtk_types::{DurationMs, HasOutcome, HeaderDigest, Outcome, PrincipalId, RequestId};
use std::collections::BTreeSet;

async fn reads<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let member = Member::enroll(pki, 734, PrincipalKind::Human).await;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let template = pki.template(SpaceTemplate::Team);
    assert_eq!(
        template.policy.min_label,
        rtk_types::ConfidentialityLabel::HostConfidential
    );
    let space = member
        .endpoint
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let mut destination = rtk_labels::inventory::Destination {
        id: rtk_labels::inventory::DestinationId([0; 16]),
        name: "gateway test operator".into(),
        kind: rtk_labels::inventory::DestinationKind::Gateway,
        placement: rtk_labels::inventory::Placement::Service {
            operator: Some("gateway test operator".parse().unwrap()),
            infrastructure: Some("gateway test account".parse().unwrap()),
        },
    };
    destination.id = destination.expected_id().unwrap();
    let inventory = member
        .endpoint
        .publish_gateway_inventory(space, vec![destination.clone()], BTreeSet::new())
        .await
        .unwrap();
    client.wait_accepted(inventory, WAIT).await.unwrap();
    let inventories = member.endpoint.gateway_inventories(space).await.unwrap();
    assert_eq!(inventories.len(), 1);
    let destinations = &inventories[0].declaration.statement.destinations;
    assert_eq!(destinations.len(), 2);
    assert_eq!(destinations[0], destination);
    assert_eq!(destinations[1].name, rtk_env::log::NOTICE);
    assert_eq!(
        destinations[1].kind,
        rtk_labels::inventory::DestinationKind::Telemetry
    );
    inventories[0]
        .declaration
        .verify(&member.endpoint.device_key())
        .unwrap();
    let id = member
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::Allow)
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "the authorized source".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.snapshot = DerivativeValue::Allow;
    let id = member.endpoint.send(compose).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let message = member.endpoint.sent_ref(id).await.unwrap();
    member
        .endpoint
        .apply_burn_feed(space, Vec::new(), pki.burn_head(space, message.seq))
        .await
        .unwrap();
    let capability = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            BTreeSet::from([Right::new("read").unwrap()]),
            DurationMs::from_mins(20),
        )
        .await
        .unwrap();
    let context = DelegateContext::new(
        PrincipalId::from_bytes([75; 16]),
        CapabilityToken::from_bytes(capability.0).unwrap(),
        member.endpoint.device_key(),
        false,
        RequestId::from_bytes([76; 16]),
    );
    let delegate = member.endpoint.delegate(context);
    let recipients = GatewayRecipients {
        gateway: rtk_policy::GatewayDeclaration {
            operator: Some("independent gateway".into()),
            infrastructure: Some("separate account".into()),
            host_independent: true,
        },
        services: vec!["delegate fetch and model provider; outside Ratatoskr control".into()],
    };
    let prepared = delegate
        .prepare_read(message, recipients.clone())
        .await
        .unwrap();
    assert_eq!(prepared.view.text.as_deref(), Some("the authorized source"));
    assert_eq!(prepared.view.author, member.principal);
    assert_eq!(prepared.view.thread, thread);
    assert_eq!(prepared.view.reply_to, None);
    let recorded = async || {
        broker
            .evidence_entries(space)
            .await
            .into_iter()
            .filter_map(
                |entry| match rtk_proto::EvidenceEvent::from_body(entry.body()).ok()? {
                    rtk_proto::EvidenceEvent::Attempt(event) => event.disclosure().cloned(),
                    _ => None,
                },
            )
            .collect::<Vec<_>>()
    };
    assert_eq!(
        recorded().await.as_slice(),
        std::slice::from_ref(&prepared.disclosure.intent)
    );
    let key = [
        space.as_bytes().as_slice(),
        prepared.disclosure.intent.statement.ledger_id.as_bytes(),
    ]
    .concat();
    let damage =
        damage::DamagedBody::record_changed(&member, "gateway-read-disclosures", key, |bytes| {
            let mut disclosure: rtk_sdk::GatewayDisclosure = rtk_codec::from_slice(bytes).unwrap();
            let mut intent = rtk_codec::to_vec(&disclosure.intent).unwrap();
            damage::alter_signature::<rtk_proto::DisclosureIntent>(&mut intent);
            disclosure.intent = rtk_codec::from_slice(&intent).unwrap();
            *bytes = rtk_codec::to_vec(&disclosure).unwrap();
        });
    let error = member
        .endpoint
        .gateway_disclosures(space, 10)
        .await
        .unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
    damage.lift();
    assert_eq!(
        member
            .endpoint
            .gateway_disclosures(space, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let host_recipients = GatewayRecipients {
        gateway: rtk_policy::GatewayDeclaration {
            operator: Some("host operator".into()),
            infrastructure: Some("host infrastructure".into()),
            host_independent: false,
        },
        services: recipients.services.clone(),
    };
    let host_error = match delegate.prepare_read(message, host_recipients).await {
        Ok(_) => panic!("host-operated gateway read escaped the host export gate"),
        Err(error) => error,
    };
    assert_eq!(host_error.outcome(), Outcome::PolicyDenied);
    let host_party: rtk_types::OperatingParty = "host operator".parse().unwrap();
    let host_parties = BTreeSet::from([host_party.clone()]);
    let mut host_destination = inventories[0].declaration.statement.destinations[0].clone();
    host_destination.name = "gateway host operator".into();
    host_destination.placement = rtk_labels::inventory::Placement::Service {
        operator: Some(host_party),
        infrastructure: Some("host infrastructure".parse().unwrap()),
    };
    host_destination.id = host_destination.expected_id().unwrap();
    assert_eq!(
        member
            .endpoint
            .publish_gateway_inventory(space, vec![host_destination.clone()], host_parties.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "a host gateway cannot join a host-confidential configuration through its declaration"
    );
    let sealed = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let authorized = member
        .endpoint
        .publish_authority(
            sealed,
            member.principal,
            rtk_sdk::AuthorityRules {
                host_exports: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(authorized, WAIT).await.unwrap();
    let declaration = member
        .endpoint
        .publish_gateway_inventory(sealed, vec![host_destination], host_parties.clone())
        .await
        .unwrap();
    client.wait_accepted(declaration, WAIT).await.unwrap();
    let host_inventory = member.endpoint.gateway_inventories(sealed).await.unwrap();
    assert_eq!(host_inventory[0].host_parties, host_parties);
    host_inventory[0]
        .declaration
        .verify(&member.endpoint.device_key())
        .unwrap();
    let wrong_reference = rtk_types::MessageRef {
        header_digest: HeaderDigest::from_bytes([91; 32]),
        ..message
    };
    let wrong_error = match delegate
        .prepare_read(wrong_reference, recipients.clone())
        .await
    {
        Ok(_) => panic!("a mismatched authenticated reference was disclosed"),
        Err(error) => error,
    };
    assert_eq!(wrong_error.outcome(), Outcome::NotFound);
    let ledger = member
        .endpoint
        .gateway_disclosures(space, 10)
        .await
        .unwrap();
    assert_eq!(ledger, vec![prepared.disclosure]);
    assert!(ledger[0].possible);
    assert_eq!(ledger[0].recipients, recipients);
    let denied = member
        .endpoint
        .send_text(space, thread, "default author restriction".into())
        .await
        .unwrap();
    client.wait_accepted(denied, WAIT).await.unwrap();
    let denied = member.endpoint.sent_ref(denied).await.unwrap();
    assert_eq!(
        delegate
            .prepare_read(denied, recipients.clone())
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::DeclinedByRecipientPolicy
    );
    assert_eq!(
        member
            .endpoint
            .gateway_disclosures(space, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let declaration = rtk_sdk::services::links::machine::Declaration {
        link: rtk_types::LinkId::from_bytes([81; 16]),
        space,
        creator: member.principal,
        device: member.device,
        creator_revocation_ids: vec![vec![1]],
        ledger: rtk_proto::LedgerId::from_bytes([82; 16]),
        level: rtk_types::LinkLevel::L3,
        verb: rtk_policy::LinkVerb::View,
        mode: rtk_policy::RetrievalMode::Repeatable,
        scope: rtk_proto::ApprovalScope::Resolved(vec![(message.seq, message.header_digest)]),
        skipped: Vec::new(),
        created_at: pki.now(),
        expiry: pki.now().saturating_add(DurationMs::from_mins(5)),
        uses: None,
        gateway: Some(rtk_sdk::services::links::machine::NamedGateway {
            principal: member.principal,
            origin: "https://gateway.example".into(),
            declaration: recipients.gateway.clone(),
        }),
        shortener: None,
        approve_on_redeem: false,
        join_target: None,
        guest_threads: BTreeSet::new(),
        enrollment_org: None,
        receiver: None,
        source_label: rtk_types::ConfidentialityLabel::Sealed,
        serving_only: true,
        admission_key: None,
    };
    let request = rtk_types::RequestId::from_bytes([83; 16]);
    member
        .endpoint
        .prepare_l3_read(declaration.clone(), request, recipients.clone())
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .gateway_disclosures(space, 10)
            .await
            .unwrap()
            .len(),
        2
    );
    let entries = recorded().await;
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries[1].statement.path,
        rtk_proto::DisclosurePath::GatewayRead
    );
    assert_eq!(entries[1].statement.expiry, Some(declaration.expiry));
    member.endpoint.burn_local(message).await.unwrap();
    assert_eq!(
        delegate
            .prepare_read(message, recipients.clone())
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::TargetBurned
    );
    assert_eq!(
        member
            .endpoint
            .gateway_disclosures(space, 10)
            .await
            .unwrap()
            .len(),
        2
    );
    // Reporting has a right of its own.
    let mut rights = member
        .endpoint
        .authority_view(space, member.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(Right::new("report").unwrap());
    let rules = rtk_sdk::AuthorityRules {
        rights: Some(rights),
        ..Default::default()
    };
    let id = member
        .endpoint
        .publish_authority(space, member.principal, rules)
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    // A report is its moderator's and an introduction its controller's, not a delegate's, whatever
    // consent the author gave (§9.4, §12.9).
    let post = async |payload: Payload, reply: Option<(rtk_types::MessageRef, &str)>| {
        let mut compose = Compose::new(space, thread, payload);
        compose.derivative_policy.snapshot = DerivativeValue::Allow;
        if let Some((target, excerpt)) = reply {
            let excerpt = rtk_proto::Excerpt::Text(excerpt.into());
            compose.reply_to = Some(target);
            compose.quote = Some(rtk_proto::Quote {
                excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
                excerpt,
            });
        }
        let id = member.endpoint.send(compose).await.unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        let sent = member.endpoint.sent_ref(id).await.unwrap();
        member
            .endpoint
            .apply_burn_feed(space, Vec::new(), pki.burn_head(space, sent.seq))
            .await
            .unwrap();
        sent
    };
    let text = |text: &str| {
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        })
    };
    // As it travels: only its author can build one, for a moderator the space has.
    #[derive(serde::Serialize)]
    struct Bundle {
        reason: rtk_crypto::HpkeEnvelope,
        reported: Vec<rtk_sdk::EncryptedReport>,
        context: Vec<rtk_sdk::EncryptedReport>,
    }
    let moderator = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(7341));
    let report = rtk_codec::to_vec(&Bundle {
        reason: rtk_crypto::hpke_seal(&moderator.public_key(), b"reason", b"", b"reason").unwrap(),
        reported: Vec::new(),
        context: Vec::new(),
    })
    .unwrap();
    assert!(rtk_codec::from_slice::<rtk_sdk::ReportBundle>(&report).is_ok());
    let report = post(Payload::Report(report), None).await;
    assert_eq!(
        delegate
            .prepare_read(report, recipients.clone())
            .await
            .err()
            .expect("a delegate reads no report")
            .outcome(),
        Outcome::NotVisible
    );
    // This library's own client quotes nothing but text, so a quote of one comes only from a
    // client that is not ours.
    let introduction = rtk_codec::to_vec(&rtk_proto::IntroductionPayload {
        subject: member.principal,
        note: "never for a model".into(),
        proposed_space: space,
    })
    .unwrap();
    let introduction = post(Payload::Introduction(introduction), None).await;
    assert_eq!(
        delegate
            .prepare_read(introduction, recipients.clone())
            .await
            .err()
            .expect("a delegate reads no introduction")
            .outcome(),
        Outcome::NotVisible
    );
    // An excerpt is the quoted author's: it needs that author's consent, not only the replier's.
    let allowed = post(text("you may show this"), None).await;
    for (target, excerpt, expected) in [
        (allowed, "show this", None),
        (
            denied,
            "author restriction",
            Some(Outcome::QuoteDeniedByAuthor),
        ),
    ] {
        let reply = post(text("see above"), Some((target, excerpt))).await;
        let read = delegate
            .prepare_read(reply, recipients.clone())
            .await
            .unwrap();
        let quote = read.view.reply.unwrap().quote.unwrap();
        match expected {
            None => assert_eq!(
                quote,
                rtk_api::dto::QuoteView::Verified {
                    text: excerpt.into()
                }
            ),
            Some(outcome) => assert_eq!(quote, rtk_api::dto::QuoteView::Hidden { outcome }),
        }
    }
    // A link's reader has no right of its own to lose, so the gateway's decides, and the space has
    // to be one that still takes part in anything.
    let declaration = rtk_sdk::services::links::machine::Declaration {
        scope: rtk_proto::ApprovalScope::Resolved(vec![(allowed.seq, allowed.header_digest)]),
        ..declaration
    };
    let read = async |request| {
        member
            .endpoint
            .prepare_l3_read(
                declaration.clone(),
                RequestId::from_bytes([request; 16]),
                recipients.clone(),
            )
            .await
            .map(drop)
            .map_err(|error| error.outcome())
    };
    assert_eq!(read(84).await, Ok(()));
    broker.withhold_evidence_acks();
    assert_eq!(read(86).await, Err(Outcome::JournalUnavailable));
    assert_eq!(
        delegate
            .prepare_read(allowed, recipients.clone())
            .await
            .map(drop)
            .map_err(|e| e.outcome()),
        Err(Outcome::JournalUnavailable)
    );
    let closed = member.endpoint.close_space(space).await.unwrap();
    client.wait_accepted(closed, WAIT).await.unwrap();
    common::eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().state == rtk_sdk::SpaceState::Closed
    })
    .await;
    assert_eq!(read(85).await, Err(Outcome::PolicyDenied));
    client.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_disclosure_precedes_plaintext_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    reads(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_disclosure_precedes_plaintext_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    reads(&pki, &broker).await;
}
