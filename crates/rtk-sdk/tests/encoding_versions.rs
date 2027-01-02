//! PRD §4.2/§22.8: incompatible persisted and signed layouts are explicitly versioned.
//! The legacy definitions below are the layouts at ca52d187; pinned fixtures must never
//! be silently reinterpreted as current policy or admission evidence.
mod common;
use common::Member;
use rtk_mls::GroupPolicy;
use rtk_policy::{CapabilityRoot, Right, SpaceTemplate, TemplatePolicy};
use rtk_proto::{DeviceCertificate, HeaderBurnClass, JoinConsent, PrincipalKind, Signed};
use rtk_sdk::{
    AuthoritySnapshot, Invitation, JoinIntent, JoinOffer, PolicyStatement, RecoveryMembership,
    SpaceKind, SpacePolicy,
};
use rtk_types::{
    ConfidentialityLabel, DeviceId, DurationMs, Generation, HasOutcome, Outcome, PrincipalId,
    SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
#[derive(Clone, Serialize, Deserialize)]
struct LegacySpacePolicy {
    name: String,

    retention_options: Option<rtk_sdk::space_management::RetentionOptions>,

    template: SpaceTemplate,

    policy: TemplatePolicy,

    label: ConfidentialityLabel,

    kind: SpaceKind,

    generation: Generation,

    retention_floor: DurationMs,

    retention_ceiling: Option<DurationMs>,

    default_burn: HeaderBurnClass,

    buckets: Vec<u32>,

    capability_root: CapabilityRoot,

    rights: BTreeMap<PrincipalId, BTreeSet<Right>>,

    kt_max_staleness: DurationMs,

    witness_k: u64,

    creator: PrincipalId,

    approval_threshold: usize,

    auditor: Option<PrincipalId>,

    authority: BTreeMap<PrincipalId, Signed<AuthoritySnapshot>>,
    recovery: Option<RecoveryMembership>,
}
impl From<&SpacePolicy> for LegacySpacePolicy {
    fn from(value: &SpacePolicy) -> Self {
        Self {
            name: value.name.clone(),
            retention_options: value.retention_options.clone(),
            template: value.template,
            policy: value.policy.clone(),
            label: value.label,
            kind: value.kind.clone(),
            generation: value.generation,
            retention_floor: value.retention_floor,
            retention_ceiling: value.retention_ceiling,
            default_burn: value.default_burn.clone(),
            buckets: value.buckets.clone(),
            capability_root: value.capability_root,
            rights: value.rights.clone(),
            kt_max_staleness: value.kt_max_staleness,
            witness_k: value.witness_k,
            creator: value.creator,
            approval_threshold: value.approval_threshold,
            auditor: value.auditor,
            authority: value.authority.clone(),
            recovery: value.recovery.clone(),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct LegacyInvitation {
    space: SpaceId,

    inviter: PrincipalId,

    inviter_device: DeviceId,

    invitee: PrincipalId,

    policy: LegacySpacePolicy,

    group: GroupPolicy,

    main_thread: ThreadId,

    expires: Timestamp,

    note: Option<String>,

    policy_statement: Signed<PolicyStatement>,

    revoked_grants: Vec<Vec<u8>>,

    broker_generation: Option<Generation>,

    join_intent: Option<Signed<JoinIntent>>,
}
impl From<&Invitation> for LegacyInvitation {
    fn from(value: &Invitation) -> Self {
        Self {
            space: value.space,
            inviter: value.inviter,
            inviter_device: value.inviter_device,
            invitee: value.invitee,
            policy: (&value.policy).into(),
            group: value.group.clone(),
            main_thread: value.main_thread,
            expires: value.expires,
            note: value.note.clone(),
            policy_statement: value.policy_statement.clone(),
            revoked_grants: value.revoked_grants.clone(),
            broker_generation: value.broker_generation,
            join_intent: value.join_intent.clone(),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct LegacyJoinOffer {
    invitation: Signed<LegacyInvitation>,

    #[serde(with = "serde_bytes")]
    key_package: Vec<u8>,

    consent: Signed<JoinConsent>,

    certificate: Signed<DeviceCertificate>,
}

/// The four-field admission record at ca52d187, before the version and egress field.
#[derive(Serialize, Deserialize)]
struct LegacyAdmissionData {
    consent: Signed<JoinConsent>,
    certificate: Signed<DeviceCertificate>,
    committer: Signed<rtk_identity::CommitterAdmission>,
    join_intent: Option<Signed<JoinIntent>>,
}

fn fixture<T: Serialize + for<'de> Deserialize<'de>>(name: &str, value: &T) -> Vec<u8> {
    let bytes = rtk_codec::to_vec(value).unwrap();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &bytes).unwrap();
    }
    let pinned = std::fs::read(path).unwrap();
    // Compare layouts with a stable fixture and prove that the old encoding remains decodable
    // under its original type, independent of the current version's implementation.
    let _: T = rtk_codec::from_slice(&pinned).unwrap();
    assert_eq!(
        rtk_codec::to_vec(&rtk_codec::from_slice::<T>(&pinned).unwrap()).unwrap(),
        pinned
    );
    pinned
}
#[tokio::test]
async fn legacy_policy_and_signed_admission_layouts_get_a_typed_version_refusal() {
    let pki = common::Pki::new(std::sync::Arc::new(rtk_env::ManualClock::new(
        rtk_env::Clock::now(&rtk_env::SystemClock),
    )));
    let alice = Member::enroll(&pki, 10951, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 10952, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    let policy = alice.endpoint.managed_policy(space).await.unwrap();
    let bytes = fixture(
        "ca52d187-space-policy.rce",
        &LegacySpacePolicy::from(&policy),
    );
    assert_eq!(
        rtk_codec::from_slice::<SpacePolicy>(&bytes)
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let legacy = Signed {
        statement: LegacyInvitation::from(&invitation.statement),
        signature: invitation.signature,
    };
    let bytes = fixture("ca52d187-invitation.rce", &legacy);
    assert_eq!(
        rtk_codec::from_slice::<Signed<Invitation>>(&bytes)
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    // The old offer's own version boundary is checked before reading its nested invitation.
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&bob, space).await,
        other => panic!("unexpected invitation decision: {other:?}"),
    };
    let legacy_offer = LegacyJoinOffer {
        invitation: legacy,
        key_package: offer.key_package,
        consent: offer.consent,
        certificate: offer.certificate,
    };
    let bytes = fixture("ca52d187-join-offer.rce", &legacy_offer);
    assert_eq!(
        rtk_codec::from_slice::<JoinOffer>(&bytes)
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
}

/// PRD §4.2/§4.6: a legacy store fails with a named version refusal before restored MLS runs.
#[tokio::test]
async fn opening_a_legacy_space_record_returns_capability_absent() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 10953, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let policy = member.endpoint.managed_policy(space).await.unwrap();
    let current = rtk_codec::to_vec(&policy).unwrap();
    let old = rtk_codec::to_vec(&LegacySpacePolicy::from(&policy)).unwrap();
    let db = rusqlite::Connection::open(&member.db).unwrap();
    let mut stored: Vec<u8> = db
        .query_row(
            "SELECT value FROM sdk_records WHERE kind='space' AND key=?1",
            [space.as_bytes()],
            |row| row.get(0),
        )
        .unwrap();
    let offset = stored
        .windows(current.len())
        .position(|bytes| bytes == current)
        .unwrap();
    stored.splice(offset..offset + current.len(), old);
    db.execute(
        "UPDATE sdk_records SET value=?1 WHERE kind='space' AND key=?2",
        rusqlite::params![stored, space.as_bytes()],
    )
    .unwrap();
    db.execute(
        "DELETE FROM sdk_records WHERE kind='singleton' AND key=?1",
        [b"sdk-record-version".as_slice()],
    )
    .unwrap();
    drop(db);
    let error = rtk_sdk::Endpoint::open(
        rtk_store::EndpointStore::open(&member.db).unwrap(),
        pki.config(member.keystore.clone(), 10954),
    )
    .await
    .err()
    .expect("legacy layouts need an explicit migration");
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
}

/// PRD §4.2/§7.5: the original gateway inventory cannot acquire an org attestation by omission.
#[tokio::test]
async fn legacy_gateway_inventory_is_refused_before_interpreting_its_signature() {
    use rtk_crypto::KeyStore;
    use rtk_labels::inventory::EgressDeclaration;
    use rtk_types::OperatingParty;
    #[derive(Serialize, Deserialize)]
    struct LegacyGatewayInventory {
        declaration: Signed<EgressDeclaration>,
        host_parties: BTreeSet<OperatingParty>,
    }
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 10955, PrincipalKind::Human).await;
    let declaration = EgressDeclaration {
        space: SpaceId::from_bytes([1; 16]),
        member: alice.principal,
        device: alice.device,
        policy_generation: Generation(1),
        issued_at: pki.now(),
        refresh_interval: DurationMs::from_days(1),
        destinations: vec![],
        persists_plaintext_to_disk: true,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: vec![],
        unknown_paths: vec![],
    };
    let legacy = LegacyGatewayInventory {
        declaration: Signed::sign(
            declaration,
            &alice
                .keystore
                .signing_key(rtk_sdk::DEVICE_KEY)
                .unwrap()
                .unwrap(),
        )
        .unwrap(),
        host_parties: BTreeSet::new(),
    };
    let old = fixture("ca52d187-gateway-inventory.rce", &legacy);
    assert_eq!(
        rtk_codec::from_slice::<rtk_sdk::GatewayInventory>(&old)
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
}

/// PRD §6.4/§4.3 and ARCHITECTURE §4.2: an incompatible admission control is denied
/// as one sequenced item, preserving the receive cursor and subsequent MLS processing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_admission_data_is_refused_without_stalling_following_items() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{
        AncestryDigest, Audience, ControlPayload, IdempotencyKey, Payload, PublicHeader,
        SealedBody, TextPayload,
    };
    use rtk_types::{Kind, OpClass, RequestId};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10961, PrincipalKind::Human).await;
    // An older peer can seal its original admission layout even though today's SDK
    // correctly refuses to prepare that outgoing control.
    let mut raw = common::raw::RawDevice::new(&pki, 10962);
    alice
        .endpoint
        .record_principal(raw.facts.clone())
        .await
        .unwrap();
    raw.know(&alice.facts);
    broker.register_device(raw.device, raw.signer.verifying_key().unwrap());
    let a = rtk_sdk::BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(common::WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(space, raw.principal).await.unwrap();
    let offer = raw.offer(&pki, invitation);
    let key_package_ref = offer.consent.statement.key_package_ref;
    let alice_key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let legacy = LegacyAdmissionData {
        consent: offer.consent.clone(),
        certificate: offer.certificate.clone(),
        committer: Signed::sign(
            rtk_identity::CommitterAdmission {
                space,
                candidate_principal: raw.principal,
                committer_principal: alice.principal,
                committer: alice.device,
                right: rtk_identity::AdmissionRight::Invite,
                key_package_ref,
                policy_generation: alice
                    .endpoint
                    .space_info(space)
                    .await
                    .unwrap()
                    .policy_generation
                    .0,
            },
            &alice_key,
        )
        .unwrap(),
        join_intent: None,
    };
    let old = fixture("ca52d187-admission-data.rce", &legacy);
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, common::WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    raw.join(&pki, &welcome);
    a.close().await;
    let info = alice.endpoint.space_info(space).await.unwrap();
    let cases = [
        (
            Payload::Control(ControlPayload::Domain {
                name: "rtk-sdk.admission".into(),
                body: old,
            }),
            Some(Outcome::CapabilityAbsent),
        ),
        (
            Payload::Control(ControlPayload::Domain {
                name: "rtk-sdk.admission".into(),
                body: Vec::new(),
            }),
            Some(Outcome::Malformed),
        ),
        (
            Payload::Text(TextPayload {
                text: "after refused admission".into(),
                supersedes: None,
            }),
            None,
        ),
    ];
    for (index, (payload, expected)) in cases.into_iter().enumerate() {
        let request_id = RequestId::from_bytes([index as u8 + 61; 16]);
        let header = PublicHeader {
            thread: info.main_thread,
            sender_device: raw.device,
            kind: payload.kind(),
            op_class: OpClass::Inform,
            request_id,
            parent_request: None,
            ancestry_digest: AncestryDigest::root(&space, &request_id),
            hop_count: 0,
            claimed_state_change: None,
            claim_generation: Generation(0),
            effect_class: None,
            audience: Audience::ThreadSubscribers,
            policy_generation: info.policy_generation,
            capability_ref: None,
            idempotency_key: IdempotencyKey([index as u8 + 61; 16]),
            ..welcome.commit_header.statement.clone()
        };
        assert!(matches!(header.kind, Kind::Control | Kind::Text));
        let body = SealedBody::new(payload, raw.franking());
        let send = raw.seal(&pki, space, header, &body);
        let accepted: rtk_proto::SendAccepted =
            broker.sequence_raw(raw.device, send).await.open().unwrap();
        let reference = accepted.annotation.statement.message_ref();
        let log = broker.log(space).await;
        let applied = alice.endpoint.space_info(space).await.unwrap().cursor;
        for delivery in log.iter().filter(|d| {
            d.annotation.statement.seq > applied && d.annotation.statement.seq < reference.seq
        }) {
            alice
                .endpoint
                .process_delivery(delivery.clone())
                .await
                .unwrap();
        }
        let delivery = log
            .into_iter()
            .find(|d| d.annotation.statement.seq == reference.seq)
            .unwrap();
        let reports = alice.endpoint.process_delivery(delivery).await.unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0]
                .denial
                .as_ref()
                .map(|denial| denial.outcome.clone()),
            expected
        );
        assert_eq!(
            alice.endpoint.space_info(space).await.unwrap().cursor,
            reference.seq
        );
        let entry = alice
            .endpoint
            .history_entry(reference)
            .await
            .unwrap()
            .unwrap();
        if let Some(outcome) = expected {
            assert_eq!(entry.status, rtk_sdk::HistoryStatus::Denied(outcome));
            assert!(
                alice
                    .endpoint
                    .inbox_entry(reference)
                    .await
                    .unwrap()
                    .is_none()
            );
        } else {
            assert_eq!(entry.status, rtk_sdk::HistoryStatus::Validated);
            let visible = alice.endpoint.visible_message(reference).await.unwrap();
            assert!(
                matches!(visible.payload, Payload::Text(ref text) if text.text == "after refused admission")
            );
        }
    }
}

/// PRD §6.4/§19 and ARCHITECTURE §5: local write failures roll back the receive
/// transaction; an authenticated admission carrier remains retryable at the same sequence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_storage_failures_roll_back_and_the_same_carrier_can_retry() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10971, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 10972, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 10973, PrincipalKind::Human).await;
    for (left, right) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        common::introduce(left, right).await;
    }
    let a = rtk_sdk::BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = rtk_sdk::BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(common::WAIT).await.unwrap();
    b.connected(common::WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    b.close().await;
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let offer = match carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&carol, space).await,
        other => panic!("unexpected invitation decision: {other:?}"),
    };
    let pending = alice.endpoint.admit(offer).await.unwrap();
    let carrier_seq = a
        .wait_accepted(pending.admission_data, common::WAIT)
        .await
        .unwrap();
    let commit_seq = a.wait_accepted(pending.commit, common::WAIT).await.unwrap();
    let mut carrier = None;
    let mut commit = None;
    for delivery in broker.log(space).await {
        let seq = delivery.annotation.statement.seq;
        if seq == carrier_seq {
            carrier = Some(delivery);
        } else if seq == commit_seq {
            commit = Some(delivery);
        } else if seq < carrier_seq && seq > bob.endpoint.space_info(space).await.unwrap().cursor {
            bob.endpoint.process_delivery(delivery).await.unwrap();
        }
    }
    let carrier = carrier.unwrap();
    let reference = carrier.annotation.statement.message_ref();
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    assert_eq!(cursor.0 + 1, carrier_seq.0);
    let database = rusqlite::Connection::open(&bob.db).unwrap();
    let admission_rows = || {
        database
            .query_row(
                "SELECT COUNT(*) FROM sdk_records WHERE kind='admission'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    let before = admission_rows();
    // Fail after the committer authorization has been written, before the carrier's data.
    // The fault affects only this receiver's real store and bypasses no protocol checks.
    database
        .execute_batch(
            "CREATE TRIGGER fail_admission_data BEFORE INSERT ON sdk_records
         WHEN NEW.kind='admission-data'
         BEGIN SELECT RAISE(ABORT, 'injected admission write failure'); END;",
        )
        .unwrap();
    let error = bob
        .endpoint
        .process_delivery(carrier.clone())
        .await
        .unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)));
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    assert!(
        bob.endpoint
            .history_entry(reference)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        admission_rows(),
        before,
        "no partial authorization survives rollback"
    );
    database
        .execute_batch("DROP TRIGGER fail_admission_data")
        .unwrap();
    let reports = bob.endpoint.process_delivery(carrier).await.unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].denial.is_none());
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        carrier_seq
    );
    assert_eq!(admission_rows(), before + 1);
    let reports = bob
        .endpoint
        .process_delivery(commit.unwrap())
        .await
        .unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].denial.is_none());
    assert!(
        bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&carol.principal)
    );
    carol
        .endpoint
        .accept_welcome(alice.endpoint.welcome(pending).await.unwrap())
        .await
        .unwrap();
    a.close().await;
}

/// The last development layout predates the first supported endpoint schema.
#[tokio::test]
async fn the_last_development_endpoint_needs_a_new_directory() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 10963, PrincipalKind::Human).await;
    rtk_sdk::Endpoint::check_layout(&member.db).unwrap();
    let db = rusqlite::Connection::open(&member.db).unwrap();
    for revision in [0x5254_4b04_u32, 0x5254_4b05] {
        assert_eq!(
            db.execute(
                "UPDATE sdk_records SET value=?1 WHERE kind='singleton' AND key=?2",
                rusqlite::params![
                    rtk_codec::to_vec(&revision).unwrap(),
                    b"sdk-record-version".as_slice()
                ],
            )
            .unwrap(),
            1
        );
        let error = rtk_sdk::Endpoint::check_layout(&member.db).unwrap_err();
        assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
        assert!(error.to_string().contains("development build"));
        assert!(error.to_string().contains("new state directory"));
    }
}

#[tokio::test]
async fn endpoint_upgrades_old_records_atomically_and_rejects_a_newer_layout() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 10964, PrincipalKind::Human).await;
    let db = rusqlite::Connection::open(&member.db).unwrap();
    let set_version = |version: u32| {
        db.execute(
            "UPDATE sdk_records SET value=?1 WHERE kind='singleton' AND key=?2",
            rusqlite::params![
                rtk_codec::to_vec(&version).unwrap(),
                b"sdk-record-version".as_slice()
            ],
        )
        .unwrap();
    };
    let version = || {
        let bytes: Vec<u8> = db
            .query_row(
                "SELECT value FROM sdk_records WHERE kind='singleton' AND key=?1",
                [b"sdk-record-version".as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        rtk_codec::from_slice::<u32>(&bytes).unwrap()
    };
    let indexed = || {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='request_origins')",
            [],
            |r| r.get::<_, bool>(0),
        )
        .unwrap()
    };
    set_version(1);
    db.execute_batch("DROP INDEX request_origins;
        INSERT INTO sdk_records VALUES('fixture',x'00',x'010203',x'0405');
        CREATE TRIGGER interrupt BEFORE UPDATE ON sdk_records WHEN old.kind='singleton' BEGIN SELECT RAISE(ABORT,'interrupted'); END;").unwrap();
    let open = || {
        rtk_sdk::Endpoint::open(
            rtk_store::EndpointStore::open(&member.db).unwrap(),
            pki.config(member.keystore.clone(), 10965),
        )
    };
    rtk_sdk::Endpoint::check_layout(&member.db).unwrap();
    assert!(open().await.is_err());
    assert_eq!(version(), 1);
    assert!(!indexed());
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    drop(open().await.unwrap());
    assert_eq!(version(), 2);
    assert!(indexed());
    set_version(3);
    assert!(
        rtk_sdk::Endpoint::check_layout(&member.db)
            .unwrap_err()
            .to_string()
            .contains("newer version")
    );
    let error = open().await.err().unwrap();
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    assert_eq!(version(), 3);
    assert!(
        db.query_row(
            "SELECT value=x'010203' AND secret=x'0405' FROM sdk_records WHERE kind='fixture'",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
}
