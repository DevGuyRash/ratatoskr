//! Creator-side fixture using public link, journal, SDK and broker interfaces.
#![allow(dead_code)]
use rtk_links::machine::*;
use rtk_proto::{EvidenceEvent, Scope, Signed};
use rtk_store::{JournalStore, PrimaryStore, SequencerLease};
use rtk_types::*;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

#[allow(clippy::too_many_arguments)]
pub async fn create<P: PrimaryStore, J: JournalStore>(
    primary: &P,
    journal: &J,
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    signer: &rtk_crypto::SigningKey,
    broker: rtk_proto::BrokerId,
    source: MessageRef,
    thread: ThreadId,
    origin: &str,
    operator: &str,
    mode: rtk_links::RetrievalMode,
    n: u8,
) -> (Signed<rtk_links::wire::CreateRequest>, Zeroizing<String>) {
    let now = endpoint.now();
    let principal = endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement
        .principal;
    let rights: BTreeSet<_> = ["link:create:L3", "declassify"]
        .into_iter()
        .map(|r| rtk_policy::Right::new(r).unwrap())
        .collect();
    let token = endpoint
        .grant_capability(
            source.space,
            endpoint.device_key(),
            rights.clone(),
            DurationMs::from_mins(20),
        )
        .await
        .unwrap();
    let root = endpoint
        .space_info(source.space)
        .await
        .unwrap()
        .capability_root;
    let revocations = rtk_policy::CapabilityToken::from_bytes(token.0)
        .unwrap()
        .revocation_ids(root)
        .unwrap();
    let draft = resolve(
        CreateSpec {
            id: LinkId::from_bytes([n; 16]),
            creator: principal,
            device: endpoint.device(),
            space: source.space,
            ledger: rtk_proto::LedgerId::from_bytes([n; 16]),
            level: LinkLevel::L3,
            verb: rtk_links::LinkVerb::View,
            mode: Some(mode),
            expiry: Some(now.saturating_add(DurationMs::from_mins(5))),
            uses: None,
            sources: vec![SnapshotSource {
                message: source,
                kind: Kind::Text,
                derivative_allowed: true,
                per_principal_burn: false,
                burn_at: None,
                ceiling_at: None,
            }],
            gateway: Some(NamedGateway {
                principal,
                origin: origin.into(),
                declaration: rtk_policy::GatewayDeclaration {
                    operator: Some(operator.into()),
                    infrastructure: Some("gateway account".into()),
                    host_independent: true,
                },
            }),
            shortener: None,
            approve_on_redeem: false,
            join_target: None,
            guest_threads: BTreeSet::new(),
            enrollment_org: None,
            receiver: None,
            reader: ReachClass::R1,
            admission_key: None,
        },
        &CreationAuthority {
            rights,
            level_enabled: true,
            creator_active: true,
            creator_revocation_ids: revocations,
            source_label: ConfidentialityLabel::Sealed,
            ceiling_at: None,
            locked: false,
            gateway_accepted: true,
            approved_scope: None,
            confirmed_scope: None,
        },
        now,
        &rtk_policy::OperationRegistry::core(),
        &Default::default(),
    )
    .unwrap();
    let confirmation = draft.declaration().confirmation_scope().unwrap();
    let scope = draft.declaration().scope.digest().unwrap();
    let plan = draft.authorize(Some(confirmation), Some(scope)).unwrap();
    let key = rtk_crypto::EffectKey::generate(&mut rtk_crypto::OsRng);
    let request = RequestId::from_bytes([n; 16]);
    let event = plan
        .disclosure_event(
            rtk_proto::AttemptRecord {
                attempt_id: AttemptId::from_bytes([n; 16]),
                effect_id: rtk_crypto::effect_id(&source.space, &request, b""),
                request_id: request,
                claim_generation: Generation(1),
                effect_class: EffectClass::E1,
                executor: endpoint.device(),
                time: now,
                disclosure_ref: None,
                args_commitment: rtk_proto::ArgsCommitment([0; 32]),
            },
            &key,
            signer,
        )
        .unwrap();
    let journal_event = EvidenceEvent::Attempt(Box::new(event.clone()));
    let scope = Scope::Space(source.space);
    let head = journal.head(scope).await.unwrap();
    journal
        .append_cas(
            scope,
            head.position + 1,
            SequencerLease::new(head.generation, broker),
            head.hash,
            journal_event.dedup_key().unwrap(),
            journal_event.to_body().unwrap(),
        )
        .await
        .unwrap();
    let control = endpoint
        .send(rtk_sdk::Compose::new(
            source.space,
            thread,
            rtk_proto::Payload::Control(plan.declaration().control_message().unwrap()),
        ))
        .await
        .unwrap();
    let seq = client
        .wait_accepted(control, std::time::Duration::from_secs(30))
        .await
        .unwrap();
    let item = primary
        .read_space_from(source.space, seq, 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let rtk_broker::wire::LogRecord::Message(message) =
        rtk_broker::wire::LogRecord::decode(&item.ciphertext).unwrap()
    else {
        panic!("sealed declaration message")
    };
    let mut ledger = rtk_labels::DisclosureLedger::new(source.space);
    ledger
        .replay_for_exported_object(
            event.clone(),
            rtk_labels::ledger::ExportedObjectId::Link(plan.declaration().link),
            Seq(head.position + 1),
            &mut rtk_labels::LabelHistory::new(),
        )
        .unwrap();
    let credential = GatewayCredential::generate(&mut rtk_crypto::OsRng);
    let authorization = credential.authorization();
    let row = NewLink::new(
        plan.activate(&ledger, &key, now).unwrap(),
        None,
        Some(credential.verifier()),
    )
    .unwrap();
    let creation = row.into_request(message.mls, event, signer).unwrap();
    let frame = client
        .domain_request(
            "link.l3".parse().unwrap(),
            rtk_broker::gateway::CREATE.into(),
            creation.statement.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        rtk_codec::from_slice::<LinkId>(&frame.body).unwrap(),
        LinkId::from_bytes([n; 16])
    );
    (creation, authorization)
}
