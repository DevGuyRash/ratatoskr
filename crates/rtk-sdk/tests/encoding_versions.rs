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
        signature: invitation.signature.clone(),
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
