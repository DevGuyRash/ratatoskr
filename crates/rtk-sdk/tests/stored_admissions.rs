//! Pinned pre-entitlement wire layouts (PRD §4.3, §19; architecture §4.2). New optional
//! fields preserve the versioned label contract's signed invitation bytes and join offers,
//! and earlier rejoin requests, exactly. Unversioned invitations remain refused.

mod common;

use common::{Member, Pki, introduce};
use rtk_crypto::{KeyStore, StatementClass};
use rtk_proto::{DeviceCertificate, JoinConsent, PrincipalKind, Signed, Statement};
use rtk_sdk::{Invitation, JoinOffer, RejoinRequest};
use rtk_types::{DeviceId, Generation, PrincipalId, SpaceId, ThreadId, Timestamp};
use serde::Serialize;

#[derive(Serialize)]
struct EarlierInvitationFields {
    label_snapshot: rtk_sdk::LabelStateSnapshot,
    space: SpaceId,
    inviter: PrincipalId,
    inviter_device: DeviceId,
    invitee: PrincipalId,
    policy: rtk_sdk::SpacePolicy,
    group: rtk_mls::GroupPolicy,
    main_thread: ThreadId,
    expires: Timestamp,
    note: Option<String>,
    policy_statement: Signed<rtk_sdk::PolicyStatement>,
    revoked_grants: Vec<Vec<u8>>,
    broker_generation: Option<Generation>,
    join_intent: Option<Signed<rtk_sdk::JoinIntent>>,
}
struct Versioned<T>(T);
impl<T: Serialize> Serialize for Versioned<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = serializer.serialize_tuple(2)?;
        tuple.serialize_element(&rtk_codec::RECORD_VERSION)?;
        tuple.serialize_element(&self.0)?;
        tuple.end()
    }
}
type EarlierInvitation = Versioned<EarlierInvitationFields>;
impl Statement for EarlierInvitation {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.invitation", rtk_crypto::KeyClass::Device)
    }
}
#[derive(Serialize)]
struct EarlierOffer<'a> {
    egress: Option<Signed<rtk_labels::inventory::EgressDeclaration>>,
    invitation: &'a Signed<EarlierInvitation>,
    #[serde(with = "serde_bytes")]
    key_package: Vec<u8>,
    consent: &'a Signed<JoinConsent>,
    certificate: &'a Signed<DeviceCertificate>,
}
#[derive(Serialize)]
struct EarlierRejoin<'a> {
    space: SpaceId,
    #[serde(with = "serde_bytes")]
    key_package: Vec<u8>,
    consent: &'a Signed<JoinConsent>,
    certificate: &'a Signed<DeviceCertificate>,
}
#[tokio::test]
async fn pre_entitlement_signed_invitation_offer_and_rejoin_keep_their_bytes() {
    let pki = Pki::new(std::sync::Arc::new(rtk_env::ManualClock::new(
        Timestamp::from_millis(1_800_000_000_000),
    )));
    let alice = Member::enroll(&pki, 9501, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9502, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let current = alice
        .endpoint
        .invite(space, bob.principal)
        .await
        .unwrap()
        .statement;
    let earlier = Versioned(EarlierInvitationFields {
        label_snapshot: current.label_snapshot,
        space: current.space,
        inviter: current.inviter,
        inviter_device: current.inviter_device,
        invitee: current.invitee,
        policy: current.policy,
        group: current.group,
        main_thread: current.main_thread,
        expires: current.expires,
        note: current.note,
        policy_statement: current.policy_statement,
        revoked_grants: current.revoked_grants,
        broker_generation: current.broker_generation,
        join_intent: current.join_intent,
    });
    let signed = Signed::sign(
        earlier,
        &alice
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    // The labels lane's required record version remains a boundary, even with valid fields.
    assert!(
        rtk_codec::from_slice::<Invitation>(&rtk_codec::to_vec(&signed.statement.0).unwrap())
            .is_err()
    );
    let invitation_bytes = rtk_codec::to_vec(&signed).unwrap();
    let invitation: Signed<Invitation> = rtk_codec::from_slice(&invitation_bytes).unwrap();
    assert_eq!(invitation.statement.sequencer, None);
    invitation.verify(&alice.endpoint.device_key()).unwrap();
    assert_eq!(rtk_codec::to_vec(&invitation).unwrap(), invitation_bytes);
    let consent = Signed::sign(
        JoinConsent {
            space,
            inviter_principal: alice.principal,
            key_package_ref: rtk_proto::KeyPackageRef([8; 32]),
            expiry: pki.now(),
            redemption: None,
        },
        &bob.keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let offer = rtk_codec::to_vec(&Versioned(EarlierOffer {
        egress: None,
        invitation: &signed,
        key_package: vec![1, 2, 3],
        consent: &consent,
        certificate: &bob.facts.chain[0].certificate,
    }))
    .unwrap();
    let decoded: JoinOffer = rtk_codec::from_slice(&offer).unwrap();
    assert_eq!(decoded.permission, None);
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), offer);
    let rejoin = rtk_codec::to_vec(&EarlierRejoin {
        space,
        key_package: vec![1, 2, 3],
        consent: &consent,
        certificate: &bob.facts.chain[0].certificate,
    })
    .unwrap();
    let decoded: RejoinRequest = rtk_codec::from_slice(&rejoin).unwrap();
    assert_eq!(decoded.permission, None);
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), rejoin);
    let vectors = [
        ("invitation", invitation_bytes),
        ("offer", offer),
        ("rejoin", rejoin),
    ]
    .map(|(name, bytes)| format!("{name} {}\n", data_encoding::HEXLOWER.encode(&bytes)))
    .concat();
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/golden/identity-admission.txt"
            ),
            &vectors,
        )
        .unwrap();
    } else {
        assert_eq!(vectors, include_str!("golden/identity-admission.txt"));
    }
}

/// PRD §4.3, §4.6: an updated invitation explicitly asks for a sequencer-bound permission.
/// A missing permission is a capability refusal, before a commit or Welcome is prepared.
#[tokio::test]
async fn an_offer_missing_the_requested_entitlement_gets_a_capability_refusal() {
    use rtk_types::HasOutcome;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 9511, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9512, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let rtk_sdk::JoinDecision::Offer(mut offer) =
        bob.endpoint.consider_invitation(invitation).await.unwrap()
    else {
        panic!("manifest allows admission");
    };
    assert!(offer.permission.is_some());
    offer.permission = None;
    let outcome = alice
        .endpoint
        .admit(*offer)
        .await
        .expect_err("no permission")
        .outcome();
    assert_eq!(outcome, rtk_types::Outcome::CapabilityAbsent);
}
