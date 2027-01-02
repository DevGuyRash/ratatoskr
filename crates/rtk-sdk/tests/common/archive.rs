//! §23.3 NG-02. Restore a snapshot across archive key rotation after a burn.
#[path = "damage.rs"]
mod damage;
use crate::common::{self, Member, Pki, WAIT, eventually, introduce, join};
use damage::{Damage, DamagedBody, DamagedCall};
use rtk_crypto::KeyStore;
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{
    ApprovalDecision, Audience, CeremonyChannel, CeremonyDecision, DerivativeValue, Payload,
    PrincipalKind, Signed, TextPayload,
};
use rtk_sdk::{
    ArchiveId, ArchivePackage, ArchivePlan, AuthorityRules, BrokerClient, Compose, EffectOutcome,
    EffectRunner, ExternalSystem, RequestSpec, SdkError, SpaceKind,
};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, RequestId, SpaceId, WakeLevel};
use std::collections::BTreeSet;

/// Bob's approval of the archive request, through the ceremony. Each approval is for its own
/// expiry: the attempt that was not sent has spent the request's approvals, and another attempt
/// needs a new one.
async fn approve(
    pki: &Pki,
    bob: &Member,
    b: &BrokerClient,
    space: SpaceId,
    request: RequestId,
    minutes: u64,
) {
    let ask = bob.endpoint.approval_request(space, request).await.unwrap();
    let SdkError::CeremonyRequired(proposal) = bob
        .endpoint
        .approve(
            ask,
            ApprovalDecision::Approve,
            pki.now().saturating_add(DurationMs::from_mins(minutes)),
        )
        .await
        .unwrap_err()
    else {
        panic!("expected ceremony")
    };
    let rendered = bob.endpoint.proposal(proposal).await.unwrap();
    let confirmation = bob
        .endpoint
        .confirm_proposal(
            rendered.proposal,
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let id = bob
        .endpoint
        .approve_with_ceremony(proposal, confirmation)
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
}

/// With `damaged`, the archive's call first meets damage to the sources Bob's storage keeps, each
/// time it is made: a source that does not decode, one that is gone, and one that decodes but no
/// longer opens its commitment. Each is a fault of Bob's storage, not a refusal of the archive,
/// so the call is not sent and the request is not failed for good; the archive is made once the
/// storage reads.
pub async fn archives<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>, damaged: bool)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let mut alice = Member::enroll(pki, 6201, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 6202, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    broker.serve_evidence();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            AuthorityRules {
                rights: Some(
                    [
                        "send",
                        "read",
                        "claim",
                        "declassify",
                        "approval:sign",
                        "approval:verify",
                    ]
                    .into_iter()
                    .map(|r| Right::new(r).unwrap())
                    .collect(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let id = alice
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::Allow)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let control = alice.endpoint.sent_ref(id).await.unwrap();
    let mut sources = Vec::new();
    for text in ["archive erased canary", "archive surviving canary"] {
        let mut message = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        message.derivative_policy.snapshot = DerivativeValue::Allow;
        let id = alice.endpoint.send(message).await.unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        sources.push(alice.endpoint.sent_ref(id).await.unwrap());
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
    }
    let archive = ArchiveId([31; 16]);
    let retention = DurationMs::from_days(1);
    let expires = pki.now().saturating_add(retention);
    let consent_a = alice
        .endpoint
        .consent_to_archive(archive, space, retention, expires, 1)
        .await
        .unwrap();
    let consent_b = bob
        .endpoint
        .consent_to_archive(archive, space, retention, expires, 1)
        .await
        .unwrap();
    let plan = ArchivePlan {
        archive,
        space,
        sources: sources.clone(),
        retention,
        custodians: vec![consent_a, consent_b],
    };
    // A control names no ceiling although the space's ends it, so none is archived.
    let mut with_control = plan.clone();
    with_control.sources.push(control);
    let refused = bob.endpoint.archive_system(with_control).await;
    assert_eq!(refused.err().unwrap().outcome(), Outcome::PolicyDenied);
    let system = ObservedArchive {
        inner: bob.endpoint.archive_system(plan.clone()).await.unwrap(),
        permit: std::sync::Mutex::new(None),
    };
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            [Right::new("declassify").unwrap()].into_iter().collect(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: "declassify".into(),
            args: rtk_codec::to_vec(&plan).unwrap(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let runner = EffectRunner::new(bob.endpoint.clone());
    runner
        .claim(&b, space, request, Generation(1))
        .await
        .unwrap();
    // The ceremony is the one that conforms to a verified client release.
    bob.endpoint
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    approve(pki, &bob, &b, space, request, 10).await;
    if damaged {
        let canary = b"archive erased canary";
        let damages: Vec<(&str, Damage<'_>)> = vec![
            (
                "a source that does not decode",
                Box::new(|| DamagedBody::undecodable(&bob, sources[0])),
            ),
            (
                "a source that is gone",
                Box::new(|| DamagedBody::missing(&bob, sources[0])),
            ),
            (
                "a source whose record is gone",
                Box::new(|| DamagedBody::record_missing(&bob, sources[0])),
            ),
            (
                "a source that does not open its commitment",
                Box::new(|| {
                    DamagedBody::new(&bob, sources[0], |bytes| {
                        let at = bytes
                            .windows(canary.len())
                            .position(|w| w == canary)
                            .unwrap();
                        bytes[at] = b'A';
                    })
                }),
            ),
        ];
        for (round, (what, damage)) in damages.into_iter().enumerate() {
            let during = DamagedCall {
                inner: &system,
                damage,
            };
            let error = runner.run(&b, space, request, &during).await.unwrap_err();
            assert_eq!(
                error.outcome(),
                Outcome::TargetUnavailable,
                "{what}: {error:?}"
            );
            approve(pki, &bob, &b, space, request, 11 + round as u64).await;
        }
    }
    let EffectOutcome::Done { response, .. } =
        runner.run(&b, space, request, &system).await.unwrap()
    else {
        panic!("archive should commit")
    };
    assert!(
        !response
            .body
            .windows(b"archive erased canary".len())
            .any(|b| b == b"archive erased canary")
    );
    let original: Signed<ArchivePackage> = rtk_codec::from_slice(&response.body).unwrap();
    // A different revision must be refused before any key or ciphertext is used.
    let mut newer = response.body.clone();
    let tag = b"\x06format\x01";
    let at = newer.windows(tag.len()).position(|w| w == tag).unwrap();
    newer[at + tag.len() - 1] = 2;
    let error = rtk_codec::from_slice::<Signed<ArchivePackage>>(&newer).unwrap_err();
    assert!(error.is_from_newer());
    assert_ne!(
        original.statement.entries[0].wrapped_key,
        original.statement.entries[1].wrapped_key
    );
    // An authenticated exporter cannot extend the declared archive lifetime in its package.
    let mut extended = original.statement.clone();
    extended.entries[0].expires = extended.entries[0].expires.saturating_add(retention);
    let signer = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .import_archive(Signed::sign(extended, &signer).unwrap())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    alice
        .endpoint
        .import_archive(original.clone())
        .await
        .unwrap();
    assert!(
        matches!(alice.endpoint.archived_body(archive,sources[0]).await.unwrap().payload, Payload::Text(t) if t.text == "archive erased canary")
    );
    alice.endpoint.burn_local(sources[0]).await.unwrap();
    bob.endpoint.burn_local(sources[0]).await.unwrap();
    let permit = system.permit.lock().unwrap().unwrap();
    let rtk_sdk::LookupAnswer::Found(current) = system.lookup(&permit).await else {
        panic!("the completed archive remains discoverable")
    };
    let current: Signed<ArchivePackage> = rtk_codec::from_slice(&current.body).unwrap();
    assert_eq!(current.statement.entries.len(), 1);
    assert_eq!(
        current.statement.entries[0]
            .annotation
            .statement
            .message_ref(),
        sources[1]
    );
    let snapshot = bob.snapshot();
    assert!(
        !snapshot
            .windows(original.statement.entries[0].wrapped_key.len())
            .any(|bytes| bytes == original.statement.entries[0].wrapped_key),
        "no cache, execution log or outcome message retains the burned wrapping"
    );

    assert_eq!(
        bob.endpoint
            .archived_body(archive, sources[0])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    // Replaying a package never restores a deleted wrapping, even before rotation.
    alice
        .endpoint
        .import_archive(original.clone())
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .archived_body(archive, sources[0])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    // §23.3 NG-02. Retain the erased mark in a snapshot that predates
    // rotation. The live key store advances with the next archive epoch.
    let after_erasure = alice.snapshot();
    let next_a = alice
        .endpoint
        .consent_to_archive(archive, space, retention, expires, 2)
        .await
        .unwrap();
    let next_b = bob
        .endpoint
        .consent_to_archive(archive, space, retention, expires, 2)
        .await
        .unwrap();
    let next = bob
        .endpoint
        .rotate_archive(archive, vec![next_a, next_b])
        .await
        .unwrap();
    assert_eq!(next.statement.entries.len(), 1);
    assert_eq!(next.statement.epoch, 2);
    assert_ne!(
        next.statement.entries[0].wrapped_key,
        original.statement.entries[1].wrapped_key
    );
    alice.endpoint.import_archive(next).await.unwrap();
    assert_eq!(
        alice
            .endpoint
            .import_archive(original)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert!(
        matches!(alice.endpoint.archived_body(archive,sources[1]).await.unwrap().payload, Payload::Text(t) if t.text == "archive surviving canary")
    );
    // §8.3. A confirmed time limit reaches a manually approved copy by the entry alone, also
    // where the custodian has no chat message for it.
    let gone = DamagedBody::record_missing(&alice, sources[1]);
    let before = alice.endpoint.space_info(space).await.unwrap();
    let (id, generation) = alice
        .endpoint
        .change_space_policy(
            space,
            before.policy_generation,
            rtk_sdk::space_management::PolicyChange {
                tighten_existing: true,
                default_burn: Some(rtk_proto::HeaderBurnClass {
                    triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterDuration {
                        after: DurationMs::from_hours(12),
                    }]),
                    hide_until_floor: false,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        let info = alice.endpoint.space_info(space).await.unwrap();
        info.policy_generation == generation
    })
    .await;
    assert_eq!(
        alice
            .endpoint
            .archived_body(archive, sources[1])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    drop(gone);
    a.close().await;
    b.close().await;
    alice.restore(pki, &after_erasure).await;
    assert_eq!(
        alice.endpoint.startup_state(),
        rtk_sdk::StartupState::Restored
    );
    assert!(alice.endpoint.resync_pending().await.unwrap());
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert!(info.devices.is_empty());
    assert_eq!(
        alice
            .endpoint
            .archived_body(archive, sources[0])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    assert!(matches!(
        alice.endpoint.archived_body(archive, sources[1]).await.unwrap().payload,
        Payload::Text(t) if t.text == "archive surviving canary"
    ));
}
struct ObservedArchive {
    inner: rtk_sdk::ArchiveSystem,
    permit: std::sync::Mutex<Option<rtk_sdk::EffectPermit>>,
}
impl ExternalSystem for ObservedArchive {
    fn declaration(&self) -> rtk_sdk::ExternalDeclaration {
        self.inner.declaration()
    }
    fn target(&self) -> &str {
        self.inner.target()
    }
    fn disclosure(&self) -> Option<rtk_sdk::Disclosure> {
        self.inner.disclosure()
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        *self.permit.lock().unwrap() = Some(*permit);
        self.inner.call(permit, op, args).await
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.inner.lookup(permit).await
    }
}
