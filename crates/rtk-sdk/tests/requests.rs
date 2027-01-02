//! Requests and their results (§6.5, §6.7, §10.4, §14.2): request records are scoped by space,
//! and a result closes a request only through its public `parent_request` lineage, with the
//! `complete` transition at the current claim generation, from the device holding that claim.
//! Even when a broker sequences whatever it is given, a result naming a request of another
//! space, one from a device without the claim, or a second result changes nothing.

mod common;

use std::collections::BTreeSet;

use common::raw::RawDevice;
use common::{CHARGE_E2, Member, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{
    AncestryDigest, Audience, HeaderBurnClass, IdempotencyKey, Payload, PrincipalKind,
    PublicHeader, ResultPayload, ResultStatus, SealedBody, SizeBucket, StateChange,
};
use rtk_sdk::{BrokerClient, EffectRunner, HistoryStatus, RequestSpec, SpaceKind};
use rtk_types::{
    DurationMs, Generation, HasOutcome, Kind, OpClass, Outcome, RequestId, RetentionClass, SpaceId,
    WakeLevel,
};

#[tokio::test]
async fn an_own_request_capability_cannot_add_rights_the_requester_does_not_hold() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 499, PrincipalKind::Agent).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    assert!(
        member
            .endpoint
            .request_capability(space, "send".into(), DurationMs::from_mins(5))
            .await
            .is_ok()
    );
    assert_eq!(
        member
            .endpoint
            .request_capability(space, "role:edit".into(), DurationMs::from_mins(5))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        member
            .endpoint
            .issue_grant(
                space,
                member.principal,
                member.endpoint.device_key(),
                BTreeSet::from([Right::new("send").unwrap()]),
                member
                    .endpoint
                    .now()
                    .saturating_add(DurationMs::from_mins(5)),
                None,
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "self authorization does not grant the administrative grant-issuing right"
    );
}

/// A forged result from the raw device: it claims to complete `request` in `space` at
/// generation 1.
fn forged_result(
    raw: &mut RawDevice,
    pki: &common::Pki,
    space: SpaceId,
    thread: rtk_types::ThreadId,
    request: RequestId,
    key: u8,
) -> rtk_proto::SendMessage {
    let own = RequestId::from_bytes([key; 16]);
    let header = PublicHeader {
        space,
        thread,
        sender_device: raw.device,
        kind: Kind::Result,
        op_class: OpClass::Inform,
        request_id: own,
        parent_request: Some(request),
        ancestry_digest: AncestryDigest::child(&AncestryDigest::root(&space, &request), &own),
        hop_count: 1,
        claimed_state_change: Some(StateChange::Complete),
        claim_generation: Generation(1),
        size_bucket: SizeBucket(0),
        audience: Audience::ThreadSubscribers,
        wake_requested: WakeLevel::None,
        wake_targets: BTreeSet::new(),
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: RetentionClass::default(),
        effect_class: None,
        idempotency_key: IdempotencyKey([key; 16]),
        file_commitment: None,
        content_commitment: rtk_crypto::ContentCommitment([0; 32]),
        policy_generation: Generation(1),
        capability_ref: None,
        prev_link: rtk_proto::ChainLink::GENESIS,
    };
    let body = SealedBody::new(
        Payload::Result(ResultPayload {
            possible_duplicates: 0,
            output_unavailable: false,
            request,
            status: ResultStatus::Completed,
            output: Vec::new(),
        }),
        raw.franking(),
    );
    raw.seal(pki, space, header, &body)
}

async fn a_result_closes_only_its_own_spaces_request_from_the_claim_holder_case<P, J>(
    pki: &common::Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    broker.stop_fencing_results();
    let alice = Member::enroll(pki, 401, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 402, PrincipalKind::Agent).await;
    let mut raw = RawDevice::new(pki, 43);
    introduce(&alice, &bob).await;
    for member in [&alice, &bob] {
        member
            .endpoint
            .record_principal(raw.facts.clone())
            .await
            .unwrap();
        raw.know(&member.facts);
    }
    broker.register_device(raw.device, raw.signer.verifying_key().unwrap());
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();

    // Space one: Alice, Bob and the raw device; Alice's request is claimed by Bob.
    let one = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, one).await;
    let invitation = alice.endpoint.invite(one, raw.principal).await.unwrap();
    let offer = raw.offer(pki, invitation);
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    raw.join(pki, &welcome);
    let info = alice.endpoint.space_info(one).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(one).await.unwrap().epoch == info.epoch
    })
    .await;
    bob.endpoint.acknowledge_membership(one, None).await.ok();
    // The space's capability root mints the requester's own token; a scoped grant would need
    // its issuer to hold the right it grants (§12.3).
    let capability = alice
        .endpoint
        .grant_capability(
            one,
            alice.endpoint.device_key(),
            BTreeSet::from([Right::new(CHARGE_E2).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let selected = RequestId::from_bytes([54; 16]);
    let (sent, request) = alice
        .endpoint
        .request_with_id(
            RequestSpec {
                space: one,
                thread: info.main_thread,
                op: CHARGE_E2.into(),
                args: rtk_codec::to_vec(&1u32).unwrap(),
                capability,
                deadline: alice
                    .endpoint
                    .now()
                    .saturating_add(DurationMs::from_hours(1)),
                parent: None,
                audience: Audience::ThreadSubscribers,
                wake: WakeLevel::Normal,
                wake_targets: BTreeSet::from([bob.principal]),
            },
            selected,
        )
        .await
        .unwrap();
    assert_eq!(request, selected);
    let seq = a.wait_accepted(sent, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(one).await.unwrap().cursor >= seq
    })
    .await;
    assert!(
        bob.endpoint
            .request_snapshot(one, request)
            .await
            .unwrap()
            .is_some(),
        "receiver request status: {:?}",
        bob.endpoint
            .history(one)
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.message.seq == seq)
            .map(|entry| entry.status)
    );
    let snapshot = alice
        .endpoint
        .request_snapshot(one, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.request, selected);
    EffectRunner::new(bob.endpoint.clone())
        .claim(&b, one, request, Generation(1))
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint
            .request_snapshot(one, request)
            .await
            .unwrap()
            .unwrap()
            .claim
            .map(|claim| claim.1),
        Some(Generation(1))
    );

    // The raw device does not hold the claim: its result is refused at step 4.
    let forged = forged_result(&mut raw, pki, one, info.main_thread, request, 61);
    let accepted: rtk_proto::SendAccepted = broker
        .sequence_raw(raw.device, forged)
        .await
        .open()
        .unwrap();
    let message = accepted.annotation.statement.message_ref();
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .history(one)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message == message)
    })
    .await;
    let entry = alice
        .endpoint
        .history(one)
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.message == message)
        .unwrap();
    assert_eq!(entry.status, HistoryStatus::Denied(Outcome::Fenced));
    assert_eq!(
        alice.endpoint.request_result(one, request).await.unwrap(),
        None
    );

    // Space two: Alice and the raw device. A result there naming space one's request ID
    // completes nothing: requests are scoped by space.
    let two = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(two, raw.principal).await.unwrap();
    let offer = raw.offer(pki, invitation);
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    raw.join(pki, &welcome);
    let thread_two = alice.endpoint.space_info(two).await.unwrap().main_thread;
    let forged = forged_result(&mut raw, pki, two, thread_two, request, 62);
    let accepted: rtk_proto::SendAccepted = broker
        .sequence_raw(raw.device, forged)
        .await
        .open()
        .unwrap();
    let message = accepted.annotation.statement.message_ref();
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .history(two)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message == message)
    })
    .await;
    assert_eq!(
        alice.endpoint.request_result(one, request).await.unwrap(),
        None
    );
    assert_eq!(
        alice.endpoint.request_result(two, request).await.unwrap(),
        None
    );

    // The claim holder's result carries the lineage and the fence, and closes the request once.
    let result = bob
        .endpoint
        .send_result(
            one,
            info.main_thread,
            request,
            ResultStatus::Completed,
            Vec::new(),
        )
        .await
        .unwrap();
    b.wait_accepted(result, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.request_result(one, request).await.unwrap() == Some(ResultStatus::Completed)
    })
    .await;
    let again = bob
        .endpoint
        .send_result(
            one,
            info.main_thread,
            request,
            ResultStatus::Completed,
            Vec::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(again.outcome(), Outcome::PolicyDenied);
    // A device without the claim cannot even send one.
    assert_eq!(
        alice
            .endpoint
            .send_result(
                one,
                info.main_thread,
                request,
                ResultStatus::Completed,
                Vec::new()
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_closes_only_its_own_spaces_request_from_the_claim_holder() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    a_result_closes_only_its_own_spaces_request_from_the_claim_holder_case(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_closes_only_its_own_spaces_request_from_the_claim_holder_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    a_result_closes_only_its_own_spaces_request_from_the_claim_holder_case(&pki, &broker).await;
}
