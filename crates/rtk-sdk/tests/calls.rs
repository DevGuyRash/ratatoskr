//! Sequenced calls through the endpoint public API (PRD §6.14, §25 B4, Appendix A).
#![cfg(feature = "calls")]
mod common;
use common::{Member, WAIT, eventually, join_beside_a_change};
#[path = "common/calls.rs"]
mod fixture;
use fixture::{Team, start_command};
#[path = "common/world.rs"]
mod world;
use rtk_calls::{
    machine::{Bandwidth, CallId, SpeakingMode, StreamInstance},
    signaling::Sdp,
};
use rtk_sdk::{BrokerClient, calls::CallCommand};
use rtk_types::{HasOutcome, Outcome};

#[tokio::test]
async fn raw_start_needs_the_sequenced_right_and_reused_nonces_cannot_reuse_call_keys() {
    let t = Team::new().await;
    t.raw(
        &t.b,
        &t.bc,
        CallCommand::Start {
            id: CallId([7; 16]),
            forwarder: "127.0.0.1:41001".parse().unwrap(),
            forwarded_by: None,
            bandwidth: Bandwidth {
                downlink_bps: 160_000,
                stream_bps: 80_000,
            },
            mode: SpeakingMode::Hidden,
        },
        Outcome::PolicyDenied,
    )
    .await;
    // The sender's own preview refuses what the sequenced path would void: visible speaking
    // cannot be selected by a start while the space policy is hidden.
    assert_eq!(
        t.a.endpoint
            .call_command(
                t.space,
                t.thread,
                CallCommand::Start {
                    id: CallId([7; 16]),
                    forwarder: "127.0.0.1:41001".parse().unwrap(),
                    forwarded_by: None,
                    bandwidth: Bandwidth {
                        downlink_bps: 160_000,
                        stream_bps: 80_000,
                    },
                    mode: SpeakingMode::Visible,
                },
            )
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    t.raw(
        &t.a,
        &t.ac,
        CallCommand::Start {
            id: CallId([7; 16]),
            forwarder: "127.0.0.1:41001".parse().unwrap(),
            forwarded_by: None,
            bandwidth: Bandwidth {
                downlink_bps: 160000,
                stream_bps: 80000,
            },
            mode: SpeakingMode::Visible,
        },
        Outcome::PolicyDenied,
    )
    .await;
    let first = t.start().await;
    let old = t.a.endpoint.call_session(first).await.unwrap().call.id();
    t.command(
        &t.a,
        &t.ac,
        CallCommand::End {
            announcement: first,
        },
    )
    .await;
    let second = t.start().await;
    assert_ne!(
        t.a.endpoint.call_session(second).await.unwrap().call.id(),
        old
    );
    assert_eq!(
        t.a.endpoint
            .call_session(first)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::TargetMismatch
    );
    t.close().await;
}

#[tokio::test]
async fn every_snapshot_of_a_call_carries_what_the_build_can_claim_about_its_media() {
    let t = Team::new().await;
    let message = t.start().await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint] {
        let state = endpoint.call_session(message).await.unwrap();
        assert_eq!(state.assurance(), rtk_types::EvidenceStatus::Unreviewed);
    }
    for (_, state) in t.a.endpoint.call_sessions().await.unwrap() {
        assert_eq!(
            state.unwrap().assurance(),
            rtk_types::EvidenceStatus::Unreviewed
        );
    }
    t.close().await;
}

#[tokio::test]
async fn a_start_must_name_a_concrete_unicast_forwarder() {
    let t = Team::new().await;
    let start = |forwarder: &str| CallCommand::Start {
        id: CallId([6; 16]),
        forwarder: forwarder.parse().unwrap(),
        forwarded_by: None,
        bandwidth: Bandwidth {
            downlink_bps: 160_000,
            stream_bps: 80_000,
        },
        mode: SpeakingMode::Hidden,
    };
    // Endpoints dial this address, so a start that cannot be dialled is void for everyone.
    for forwarder in ["127.0.0.1:0", "0.0.0.0:41001", "224.0.0.1:41001"] {
        assert_eq!(
            t.a.endpoint
                .call_command(t.space, t.thread, start(forwarder))
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::Malformed,
            "{forwarder}"
        );
    }
    t.command(&t.a, &t.ac, start("127.0.0.1:41001")).await;
    t.close().await;
}

#[tokio::test]
async fn raw_join_rechecks_rights_sdp_epoch_reference_and_stream_replay() {
    let t = Team::new().await;
    let message = t.start().await;
    assert_eq!(
        t.b.endpoint
            .prepare_call_media(message)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    t.rights(t.b.principal, false, true).await;
    let command = t.join_command(&t.b, message).await;
    t.rights(t.b.principal, false, false).await;
    t.raw(&t.b, &t.bc, command, Outcome::PolicyDenied).await;
    t.rights(t.b.principal, false, true).await;
    let command = t.join_command(&t.b, message).await;
    let CallCommand::Join {
        epoch,
        stream,
        offer,
        ..
    } = command.clone()
    else {
        unreachable!()
    };
    t.raw(
        &t.b,
        &t.bc,
        CallCommand::Join {
            announcement: message,
            epoch: epoch + 1,
            stream,
            offer: offer.clone(),
        },
        Outcome::EpochStale,
    )
    .await;
    let mut wrong = message;
    wrong.seq.0 += 1;
    t.raw(
        &t.b,
        &t.bc,
        CallCommand::Join {
            announcement: wrong,
            epoch,
            stream,
            offer: offer.clone(),
        },
        Outcome::TargetMismatch,
    )
    .await;
    let nonconforming = offer.as_str().replace("cbr=1", "cbr=0");
    assert_ne!(nonconforming, offer.as_str());
    t.raw(
        &t.b,
        &t.bc,
        CallCommand::Join {
            announcement: message,
            epoch,
            stream,
            offer: Sdp::new(nonconforming).unwrap(),
        },
        Outcome::PolicyDenied,
    )
    .await;
    // An offer that keeps the profile but that the adopted SDP parser refuses is void at every
    // receiver, so it can never reach the owner's forwarder.
    let unparseable = offer
        .as_str()
        .replace("UDP/TLS/RTP/SAVPF 111", "UDP/TLS/RTP/SAVPF 99999");
    assert_ne!(unparseable, offer.as_str());
    t.raw(
        &t.b,
        &t.bc,
        CallCommand::Join {
            announcement: message,
            epoch,
            stream,
            offer: Sdp::new(unparseable).unwrap(),
        },
        Outcome::Malformed,
    )
    .await;
    t.command(&t.b, &t.bc, command.clone()).await;
    assert_eq!(
        t.a.endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .participants()
            .len(),
        1
    );
    t.command(
        &t.b,
        &t.bc,
        CallCommand::Leave {
            announcement: message,
        },
    )
    .await;
    t.raw(&t.b, &t.bc, command, Outcome::PolicyDenied).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    t.close().await;
}

#[tokio::test]
async fn moderation_and_explicit_speaking_policy_are_authorized_and_labelled() {
    let t = Team::new().await;
    let message = t.start().await;
    t.raw(
        &t.b,
        &t.bc,
        CallCommand::End {
            announcement: message,
        },
        Outcome::PolicyDenied,
    )
    .await;
    let generation =
        t.a.endpoint
            .call_speaking_policy(t.space)
            .await
            .unwrap()
            .generation;
    t.raw(
        &t.b,
        &t.bc,
        CallCommand::SpeakingMode {
            generation,
            mode: SpeakingMode::Visible,
        },
        Outcome::PolicyDenied,
    )
    .await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.a, &t.ac, t.join_command(&t.a, message).await)
        .await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    t.raw(
        &t.b,
        &t.bc,
        CallCommand::Mute {
            announcement: message,
            device: t.a.device,
            muted: true,
        },
        Outcome::PolicyDenied,
    )
    .await;
    t.command(
        &t.b,
        &t.bc,
        CallCommand::Mute {
            announcement: message,
            device: t.b.device,
            muted: true,
        },
    )
    .await;
    assert!(
        t.a.endpoint
            .call_session(message)
            .await
            .unwrap()
            .muted
            .contains(&t.b.device)
    );
    let generation =
        t.a.endpoint
            .call_speaking_policy(t.space)
            .await
            .unwrap()
            .generation;
    t.command(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation,
            mode: SpeakingMode::Visible,
        },
    )
    .await;
    let state = t.b.endpoint.call_session(message).await.unwrap();
    assert_eq!(state.call.mode(), SpeakingMode::Visible);
    assert!(state.call.participants().is_empty());
    assert!(
        t.b.endpoint
            .space_inventories(t.space)
            .await
            .unwrap()
            .combinations
            .reductions
            .iter()
            .any(|r| r.id.to_string() == "LR-17")
    );
    let preview =
        t.b.endpoint
            .evaluate_preflight(
                t.space,
                rtk_policy::OperationRequest::new("send", rtk_codec::to_vec(&"hello").unwrap()),
                rtk_explain::preflight::ActionKind::Send(
                    rtk_wake::WakeRequest::new(rtk_types::WakeLevel::None, []).unwrap(),
                ),
                true,
                None,
            )
            .await
            .unwrap();
    assert!(
        preview
            .combinations
            .reductions
            .iter()
            .any(|r| r.id.to_string() == "LR-17")
    );
    t.raw(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation,
            mode: SpeakingMode::Hidden,
        },
        Outcome::CasConflict,
    )
    .await;
    t.close().await;
}

#[tokio::test]
async fn the_newcomers_label_follows_the_policy_it_is_handed() {
    use rtk_types::Generation;
    // The clock stands still, so no freshness deadline can move the label on its own.
    let t = Team::on(common::Pki::new(driven_clock())).await;
    t.command(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation: Generation(0),
            mode: SpeakingMode::Visible,
        },
    )
    .await;
    // Admitted, the newcomer's label follows the policy it was handed from its first range, as
    // the others' does.
    let c = t.admit_unconfirmed(15003, &[]).await;
    assert!(speaking_shown(&c.member, t.space).await);
    t.confirmed(&c.member).await;
    assert!(speaking_shown(&c.member, t.space).await);
    assert!(speaking_shown(&t.a, t.space).await);
    // The label history it keeps goes on from the policy too (§3.5): it records the label the
    // others record from the item that handed it the policy on.
    all_caught_up(&t, &[&c]).await;
    let current = |endpoint: &rtk_sdk::Endpoint| {
        let endpoint = endpoint.clone();
        let space = t.space;
        async move {
            endpoint
                .space_inventories(space)
                .await
                .unwrap()
                .history
                .current()
                .unwrap()
                .decision
                .clone()
        }
    };
    assert_eq!(
        current(&c.member.endpoint).await,
        current(&t.a.endpoint).await
    );
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn the_speaking_policy_needs_space_admin_even_with_no_call_running() {
    let t = Team::new().await;
    let policy = t.a.endpoint.call_speaking_policy(t.space).await.unwrap();
    assert_eq!(policy.mode, SpeakingMode::Hidden);
    let visible = CallCommand::SpeakingMode {
        generation: policy.generation,
        mode: SpeakingMode::Visible,
    };
    t.raw(&t.b, &t.bc, visible.clone(), Outcome::PolicyDenied)
        .await;
    assert_eq!(
        t.b.endpoint
            .call_speaking_policy(t.space)
            .await
            .unwrap()
            .mode,
        SpeakingMode::Hidden
    );
    t.command(&t.a, &t.ac, visible).await;
    let changed = t.b.endpoint.call_speaking_policy(t.space).await.unwrap();
    assert_eq!(changed.mode, SpeakingMode::Visible);
    assert_eq!(changed.generation.0, policy.generation.0 + 1);
    // The choice is the space's: a later call may now start visible.
    t.command(
        &t.a,
        &t.ac,
        CallCommand::Start {
            id: CallId([8; 16]),
            forwarder: "127.0.0.1:41001".parse().unwrap(),
            forwarded_by: None,
            bandwidth: Bandwidth {
                downlink_bps: 160_000,
                stream_bps: 80_000,
            },
            mode: SpeakingMode::Visible,
        },
    )
    .await;
    t.close().await;
}

#[tokio::test]
async fn epoch_rotation_removes_future_media_keys_through_the_public_endpoint() {
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.a, &t.ac, t.join_command(&t.a, message).await)
        .await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    let mut removed =
        rtk_calls::keys::MediaCrypto::new(t.b.endpoint.call_epoch_keys(message).await.unwrap())
            .unwrap();
    let mut kept =
        rtk_calls::keys::MediaCrypto::new(t.a.endpoint.call_epoch_keys(message).await.unwrap())
            .unwrap();
    let before = kept.encrypt(&[2; 80]).unwrap();
    assert!(removed.decrypt(&before).is_ok());
    let id =
        t.a.endpoint
            .remove_device(t.space, t.b.device)
            .await
            .unwrap();
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    let next = t.a.endpoint.call_epoch_keys(message).await.unwrap();
    assert!(next.context().epoch > kept.context().epoch);
    kept.install_epoch(next).unwrap();
    assert!(removed.decrypt(&kept.encrypt(&[3; 80]).unwrap()).is_err());
    assert!(
        !t.a.endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&t.b.device)
    );
    eventually(&t.b.endpoint, || async {
        t.b.endpoint.call_epoch_keys(message).await.is_err()
    })
    .await;
    t.close().await;
}

#[tokio::test]
async fn recording_and_other_pending_edits_reach_the_call_peer_together() {
    use rtk_labels::inventory::DestinationKind;
    let t = Team::new().await;
    let message = t.start().await;
    t.command(&t.a, &t.ac, t.join_command(&t.a, message).await)
        .await;
    t.gate.hold();
    let class = rtk_types::DelegateClass::D2;
    let delegate =
        t.a.endpoint
            .publish_delegate(t.space, rtk_types::PrincipalId::from_bytes([81; 16]), class)
            .await
            .unwrap()
            .unwrap();
    let recording = fixture::confirm_recording(&t.a, message).await;
    let backup = t.a.endpoint.declare_backup(t.space, false).await.unwrap();
    t.gate.release();
    t.ac.wait_accepted(delegate, WAIT).await.unwrap();
    t.ac.wait_accepted(recording, WAIT).await.unwrap();
    let seq = t.ac.wait_accepted(backup, WAIT).await.unwrap();
    eventually(&t.b.endpoint, || async {
        t.b.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    let seen = t.b.endpoint.space_inventories(t.space).await.unwrap();
    let (at, signed) = seen
        .declarations
        .iter()
        .find(|(_, d)| d.statement.device == t.a.device)
        .unwrap();
    assert_eq!(*at, seq);
    let d = &signed.statement;
    assert!(d.user_backup && d.persists_plaintext_to_disk);
    assert!(
        d.destinations
            .iter()
            .any(|item| item.kind == DestinationKind::Delegate { class })
    );
    assert!(
        d.destinations
            .iter()
            .any(|item| item.kind == DestinationKind::Archive)
    );
    assert!(
        t.b.endpoint
            .call_session(message)
            .await
            .unwrap()
            .recordings
            .contains_key(&t.a.device)
    );
    t.close().await;
}

#[tokio::test]
async fn confirming_the_ceremony_declares_ledgers_and_announces_the_recording() {
    use rtk_crypto::KeyStore;
    use rtk_proto::*;
    let t = Team::new().await;
    let message = t.start().await;
    let propose = |member: &common::Member, recorder| {
        let endpoint = member.endpoint.clone();
        async move {
            endpoint
                .propose_call_recording(message, recorder)
                .await
                .err()
                .map(|e| e.outcome())
        }
    };
    // Only a participant records, and only as itself.
    assert_eq!(
        propose(&t.a, t.a.principal).await,
        Some(Outcome::PolicyDenied)
    );
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    assert_eq!(
        propose(&t.b, t.a.principal).await,
        Some(Outcome::PolicyDenied)
    );
    // The destination extends the member's own published declaration; B has none.
    assert_eq!(
        propose(&t.b, t.b.principal).await,
        Some(Outcome::PolicyInputStale)
    );
    t.command(&t.a, &t.ac, t.join_command(&t.a, message).await)
        .await;
    let id =
        t.a.endpoint
            .propose_call_recording(message, t.a.principal)
            .await
            .unwrap();
    let rendered = t.a.endpoint.proposal(id).await.unwrap();
    assert!(rendered.text.contains("unproven in this build"));
    let key =
        t.a.keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
    let confirm = |channel| {
        Signed::sign(
            CeremonyConfirmation {
                proposal: id,
                class: CeremonyClass::DestinationGrowth,
                decision: CeremonyDecision::Confirm,
                rendered: rendered.digest,
                channel,
                device: t.a.device,
                confirmed_at: t.pki.now(),
            },
            &key,
        )
        .unwrap()
    };
    // The shell the agent runs in cannot complete it; nothing is declared or ledgered.
    assert_eq!(
        t.a.endpoint
            .approve_with_ceremony(id, confirm(CeremonyChannel::SharedShell))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::SeparationRequired
    );
    assert!(
        t.a.endpoint
            .disclosures(t.space, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    let announced =
        t.a.endpoint
            .approve_with_ceremony(id, confirm(CeremonyChannel::SeparateDevice))
            .await
            .unwrap();
    t.ac.wait_accepted(announced, WAIT).await.unwrap();
    // Every participant learns of it from the same sequenced control, with its ledger entry.
    for member in [&t.a, &t.b] {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .call_session(message)
                .await
                .unwrap()
                .recordings
                .contains_key(&t.a.device)
        })
        .await;
        let entries = member
            .endpoint
            .disclosures(t.space, None, 10)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].intent.statement.path,
            DisclosurePath::CallRecording
        );
    }
    // The proposal is consumed: the same confirmation cannot start a second recording.
    assert!(
        t.a.endpoint
            .approve_with_ceremony(id, confirm(CeremonyChannel::SeparateDevice))
            .await
            .is_err()
    );
    t.close().await;
}

#[tokio::test]
async fn raw_recording_requires_a_separated_confirmation_and_declared_ledgered_destination() {
    use rtk_crypto::KeyStore;
    use rtk_proto::*;
    use rtk_types::*;
    let t = Team::new().await;
    let message = t.start().await;
    t.command(&t.a, &t.ac, t.join_command(&t.a, message).await)
        .await;
    let id =
        t.a.endpoint
            .propose_call_recording(message, t.a.principal)
            .await
            .unwrap();
    let rendered = t.a.endpoint.proposal(id).await.unwrap();
    let rtk_sdk::TypedDecision::CallRecording(decision) =
        rtk_codec::from_slice(&rendered.proposal.decision).unwrap()
    else {
        unreachable!()
    };
    let key =
        t.a.keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
    let confirm = |channel| {
        Signed::sign(
            CeremonyConfirmation {
                proposal: id,
                class: CeremonyClass::DestinationGrowth,
                decision: CeremonyDecision::Confirm,
                rendered: rendered.digest,
                channel,
                device: t.a.device,
                confirmed_at: t.pki.now(),
            },
            &key,
        )
        .unwrap()
    };
    let mut declaration =
        t.a.endpoint
            .space_inventories(t.space)
            .await
            .unwrap()
            .declarations
            .into_iter()
            .find(|(_, d)| d.statement.device == t.a.device)
            .unwrap()
            .1
            .statement;
    declaration.issued_at = t.pki.now();
    declaration.policy_generation =
        t.a.endpoint
            .space_info(t.space)
            .await
            .unwrap()
            .policy_generation;
    declaration.persists_plaintext_to_disk = true;
    let inventory = |d| {
        Signed::sign(
            rtk_sdk::GatewayInventory {
                declaration: Signed::sign(d, &key).unwrap(),
                host_parties: Default::default(),
                org_attestation: None,
            },
            &key,
        )
        .unwrap()
    };
    let missing = inventory(declaration.clone());
    declaration.destinations.push(decision.destination.clone());
    let declared = inventory(declaration);
    let ledger = LedgerId::from_bytes([75; 16]);
    let attempt = AttemptId::from_bytes([76; 16]);
    let state = t.a.endpoint.call_session(message).await.unwrap();
    let disclosure = state
        .call
        .record_start(
            t.a.device,
            rtk_calls::machine::PlaintextDestination {
                name: decision.destination.name,
                host_operated: false,
            },
            ledger,
            attempt,
            t.pki.now(),
        )
        .unwrap()
        .disclosure;
    let record = Signed::sign(
        AttemptRecord {
            attempt_id: attempt,
            effect_id: EffectId::from_bytes([77; 32]),
            request_id: RequestId::from_bytes(state.call.id().0),
            claim_generation: Generation(0),
            effect_class: EffectClass::E1,
            executor: t.a.device,
            time: disclosure.time,
            disclosure_ref: Some(ledger),
            args_commitment: ArgsCommitment([0; 32]),
        },
        &key,
    )
    .unwrap();
    let event = AttemptEvent::new(
        record,
        Some(Signed::sign(disclosure, &key).unwrap()),
        Default::default(),
    )
    .unwrap();
    let mut proof = rtk_sdk::calls::CallRecordingProof {
        proposal: rendered.proposal.clone(),
        confirmation: confirm(CeremonyChannel::SharedShell),
        inventory: declared.clone(),
        event,
    };
    // The recorder's own endpoint holds it to a confirmation by a device of its own.
    let mut foreign = proof.clone();
    foreign.confirmation = Signed::sign(
        CeremonyConfirmation {
            device: t.b.device,
            ..confirm(CeremonyChannel::SeparateDevice).statement
        },
        &t.b.keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        t.a.endpoint
            .call_command(t.space, t.thread, CallCommand::Record(Box::new(foreign)),)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    t.raw(
        &t.a,
        &t.ac,
        CallCommand::Record(Box::new(proof.clone())),
        Outcome::SeparationRequired,
    )
    .await;
    assert!(
        t.a.endpoint
            .disclosures(t.space, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    proof.confirmation = confirm(CeremonyChannel::SeparateDevice);
    proof.inventory = missing;
    t.raw(
        &t.a,
        &t.ac,
        CallCommand::Record(Box::new(proof.clone())),
        Outcome::PolicyDenied,
    )
    .await;
    assert!(
        t.a.endpoint
            .disclosures(t.space, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    proof.inventory = declared;
    let mut narrow = rtk_sdk::Compose::new(
        t.space,
        t.thread,
        Payload::Control(ControlPayload::Domain {
            name: "rtk-sdk.call/1".into(),
            body: rtk_codec::to_vec(&CallCommand::Record(Box::new(proof.clone()))).unwrap(),
        }),
    );
    narrow.audience = Audience::Principals([t.a.principal].into());
    let id = t.a.endpoint.send(narrow).await.unwrap();
    assert_eq!(
        t.ac.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert!(
        t.a.endpoint
            .disclosures(t.space, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    t.command(&t.a, &t.ac, CallCommand::Record(Box::new(proof)))
        .await;
    let observed = t.b.endpoint.call_session(message).await.unwrap();
    assert_eq!(observed.recordings.get(&t.a.device), Some(&ledger));
    let entries = t.b.endpoint.disclosures(t.space, None, 10).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].intent.statement.path,
        DisclosurePath::CallRecording
    );
    assert!(
        t.b.endpoint
            .space_inventories(t.space)
            .await
            .unwrap()
            .plaintext
            .destinations
            .iter()
            .any(|d| d.destination.contains("endpoint recording"))
    );
    t.close().await;
}

#[tokio::test]
async fn answers_belong_to_the_owner_and_to_the_devices_current_stream() {
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    let current = t.a.endpoint.call_session(message).await.unwrap();
    let stream = *current.call.participants().get(&t.b.device).unwrap();
    let sdp = t.forwarder_answer(message, t.b.device).await;
    let answer = |stream| CallCommand::Answer {
        announcement: message,
        device: t.b.device,
        stream,
        sdp: sdp.clone(),
    };
    // Only the call owner runs the forwarder, and only for the stream it was computed for.
    t.raw(&t.b, &t.bc, answer(stream), Outcome::PolicyDenied)
        .await;
    t.raw(
        &t.a,
        &t.ac,
        answer(StreamInstance::next(stream.generation()).unwrap()),
        Outcome::PolicyDenied,
    )
    .await;
    // An answer is stored only when the joiner's endpoint can take it: it must parse, and
    // name the call's forwarder, or it would poison the joiner's media process.
    let poisoned = |text: String| CallCommand::Answer {
        announcement: message,
        device: t.b.device,
        stream,
        sdp: Sdp::new(text).unwrap(),
    };
    let unparseable = sdp
        .as_str()
        .replace("UDP/TLS/RTP/SAVPF 111", "UDP/TLS/RTP/SAVPF 99999");
    assert_ne!(unparseable, sdp.as_str());
    t.raw(&t.a, &t.ac, poisoned(unparseable), Outcome::Malformed)
        .await;
    t.raw(&t.a, &t.ac, poisoned("v=0".into()), Outcome::Malformed)
        .await;
    let elsewhere = sdp.as_str().replace("41001", "41999");
    assert_ne!(elsewhere, sdp.as_str());
    t.raw(&t.a, &t.ac, poisoned(elsewhere), Outcome::PolicyDenied)
        .await;
    t.command(&t.a, &t.ac, answer(stream)).await;
    assert_eq!(
        t.b.endpoint.call_session(message).await.unwrap().answers,
        [(t.b.device, sdp)].into()
    );
    t.command(
        &t.b,
        &t.bc,
        CallCommand::Leave {
            announcement: message,
        },
    )
    .await;
    let after = t.a.endpoint.call_session(message).await.unwrap();
    assert!(after.answers.is_empty() && after.offers.is_empty());
    t.close().await;
}

#[tokio::test]
async fn revoking_call_join_removes_the_participant_at_the_sequenced_change() {
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint] {
        assert!(
            endpoint
                .call_session(message)
                .await
                .unwrap()
                .call
                .participants()
                .contains_key(&t.b.device)
        );
    }
    t.rights(t.b.principal, false, false).await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint] {
        let state = endpoint.call_session(message).await.unwrap();
        assert!(state.call.participants().is_empty());
        assert!(state.offers.is_empty());
    }
    assert_eq!(
        t.b.endpoint
            .call_epoch_keys(message)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    t.close().await;
}

/// PRD §6.14, §17.6: a participation carries a telephone only where its device declared a voice bridge
/// to the space, whose words name who hears the call. Everyone holds the same, a newcomer too.
#[tokio::test]
async fn only_a_declared_voice_bridge_carries_a_telephone() {
    use rtk_labels::inventory::{Destination, DestinationId, DestinationKind, Placement};
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    let carry = |caller: &str| CallCommand::Phone {
        announcement: message,
        caller: caller.into(),
    };
    let phone = "voice:application/+15550100099";
    // Not in the call, and then in it without having declared where its audio goes.
    t.raw(&t.b, &t.bc, carry(phone), Outcome::PolicyDenied)
        .await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    t.raw(&t.b, &t.bc, carry(phone), Outcome::PolicyDenied)
        .await;
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: "Phone calls through a provider and the carriers".into(),
        kind: DestinationKind::Bridge {
            platform: "voice".into(),
            mode: rtk_proto::BridgeMode::Mirror,
        },
        placement: Placement::Service {
            operator: Some("Acme".parse().unwrap()),
            infrastructure: Some("Acme".parse().unwrap()),
        },
    };
    destination.id = destination.expected_id().unwrap();
    let declared =
        t.b.endpoint
            .publish_bridge_destination(t.space, destination.clone(), false)
            .await
            .unwrap();
    t.bc.wait_accepted(declared, WAIT).await.unwrap();
    for caller in ["", "two\nlines", &"x".repeat(129)] {
        t.raw(&t.b, &t.bc, carry(caller), Outcome::PolicyDenied)
            .await;
    }
    t.command(&t.b, &t.bc, carry(phone)).await;
    let carried = [(
        t.b.device,
        rtk_sdk::calls::CallPhone {
            caller: phone.into(),
            heard_by: format!(
                "{}; bridge operated by Acme on infrastructure of Acme",
                destination.name
            ),
        },
    )];
    let c = t.admit(15003, &[]).await;
    let members = [&t.a.endpoint, &t.b.endpoint, &c.member.endpoint];
    eventually(&c.member.endpoint, || async {
        c.member.endpoint.call_session(message).await.is_ok()
    })
    .await;
    for endpoint in members {
        assert_eq!(
            endpoint.call_session(message).await.unwrap().phones,
            carried.clone().into()
        );
    }
    agree(&members, message).await;
    // The telephone leaves with the device that carried it.
    let leave = CallCommand::Leave {
        announcement: message,
    };
    t.command(&t.b, &t.bc, leave).await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint] {
        let state = endpoint.call_session(message).await.unwrap();
        assert!(state.phones.is_empty());
    }
    c.close().await;
    t.close().await;
}

/// The call as a member holds it, other than the SDP the owner and the participants trade.
async fn standing(endpoint: &rtk_sdk::Endpoint, message: rtk_types::MessageRef) -> Vec<u8> {
    let state = endpoint.call_session(message).await.unwrap();
    rtk_codec::to_vec(&(
        state.announcement,
        &state.call,
        state.forwarder,
        state.thread,
        &state.muted,
        &state.recordings,
        &state.phones,
    ))
    .unwrap()
}
/// Every member derives the same call, and the same speaking policy.
async fn agree(members: &[&rtk_sdk::Endpoint], message: rtk_types::MessageRef) {
    let space = message.space;
    let first = standing(members[0], message).await;
    let policy = members[0].call_speaking_policy(space).await.unwrap();
    for member in &members[1..] {
        assert!(standing(member, message).await == first, "same call");
        let other = member.call_speaking_policy(space).await.unwrap();
        assert_eq!(
            (other.mode, other.generation),
            (policy.mode, policy.generation)
        );
    }
}

#[tokio::test]
async fn a_device_admitted_during_a_call_takes_the_call_and_the_policy_as_they_stood() {
    use rtk_types::Generation;
    let t = Team::new().await;
    // The space selected visible speaking before the call: generation 1.
    t.command(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation: Generation(0),
            mode: SpeakingMode::Visible,
        },
    )
    .await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    let before = t.a.endpoint.call_session(message).await.unwrap().call;
    let c = t.admit(15003, &[]).await;
    let members = [&t.a.endpoint, &t.b.endpoint, &c.member.endpoint];
    eventually(&c.member.endpoint, || async {
        c.member.endpoint.call_session(message).await.is_ok()
    })
    .await;
    // The newcomer derives what the others derive: the roster at the admission's epoch, the
    // participant, the policy and its generation.
    agree(&members, message).await;
    // The members that already held the call keep all of it, SDP included; the newcomer holds
    // none of it, as it takes no part in that negotiation.
    assert!(
        t.a.endpoint
            .call_session(message)
            .await
            .unwrap()
            .offers
            .contains_key(&t.b.device)
    );
    assert!(
        c.member
            .endpoint
            .call_session(message)
            .await
            .unwrap()
            .offers
            .is_empty()
    );
    let call = c.member.endpoint.call_session(message).await.unwrap().call;
    assert!(call.roster().contains(&c.member.device) && call.epoch() > before.epoch());
    assert_eq!(
        call.participants().keys().copied().collect::<Vec<_>>(),
        [t.b.device]
    );
    let policy = c
        .member
        .endpoint
        .call_speaking_policy(t.space)
        .await
        .unwrap();
    assert_eq!(
        (policy.mode, policy.generation),
        (SpeakingMode::Visible, Generation(1))
    );
    // It takes part: with the right it joins, and every member sees it in the call.
    t.rights(c.member.principal, false, true).await;
    eventually(&c.member.endpoint, || async {
        c.member
            .endpoint
            .authority_view(t.space, c.member.principal)
            .await
            .is_ok_and(|v| {
                v.rights
                    .contains(&rtk_policy::Right::new("call:join").unwrap())
            })
    })
    .await;
    let join = t.join_command(&c.member, message).await;
    t.command(&c.member, &c.client, join).await;
    for endpoint in members {
        eventually(endpoint, || async {
            endpoint
                .call_session(message)
                .await
                .unwrap()
                .call
                .participants()
                .contains_key(&c.member.device)
        })
        .await;
    }
    agree(&members, message).await;
    // Its view of the policy holds for what follows. A visible call can start only because the
    // newcomer's policy is visible, and the compare-and-set on generation 1 only applies where
    // that is the generation.
    t.command(
        &t.a,
        &t.ac,
        CallCommand::End {
            announcement: message,
        },
    )
    .await;
    let start = CallCommand::Start {
        id: CallId([8; 16]),
        forwarder: "127.0.0.1:41001".parse().unwrap(),
        forwarded_by: None,
        bandwidth: Bandwidth {
            downlink_bps: 160_000,
            stream_bps: 80_000,
        },
        mode: SpeakingMode::Visible,
    };
    let id =
        t.a.endpoint
            .call_command(t.space, t.thread, start)
            .await
            .unwrap();
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    let second = t.a.endpoint.sent_ref(id).await.unwrap();
    for endpoint in members {
        eventually(endpoint, || async {
            endpoint.call_session(second).await.is_ok()
        })
        .await;
    }
    t.command(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation: Generation(1),
            mode: SpeakingMode::Hidden,
        },
    )
    .await;
    for endpoint in members {
        eventually(endpoint, || async {
            let policy = endpoint.call_speaking_policy(t.space).await.unwrap();
            (policy.mode, policy.generation) == (SpeakingMode::Hidden, Generation(2))
                && endpoint.call_session(second).await.unwrap().call.mode() == SpeakingMode::Hidden
        })
        .await;
    }
    agree(&members, second).await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_device_admitted_with_no_call_running_takes_the_speaking_policy() {
    use rtk_types::Generation;
    let t = Team::new().await;
    t.command(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation: Generation(0),
            mode: SpeakingMode::Visible,
        },
    )
    .await;
    let c = t.admit(15003, &[]).await;
    eventually(&c.member.endpoint, || async {
        let policy = c
            .member
            .endpoint
            .call_speaking_policy(t.space)
            .await
            .unwrap();
        (policy.mode, policy.generation) == (SpeakingMode::Visible, Generation(1))
    })
    .await;
    assert!(c.member.endpoint.call_sessions().await.unwrap().is_empty());
    // The next change compares against the generation everyone holds.
    t.command(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation: Generation(1),
            mode: SpeakingMode::Hidden,
        },
    )
    .await;
    eventually(&c.member.endpoint, || async {
        let policy = c
            .member
            .endpoint
            .call_speaking_policy(t.space)
            .await
            .unwrap();
        (policy.mode, policy.generation) == (SpeakingMode::Hidden, Generation(2))
    })
    .await;
    c.close().await;
    t.close().await;
}

fn driven_clock() -> std::sync::Arc<rtk_env::ManualClock> {
    use rtk_env::Clock;
    std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::SystemClock.now()))
}
async fn all_caught_up(t: &Team, guests: &[&fixture::Guest]) {
    let tip = t.tip().await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint]
        .into_iter()
        .chain(guests.iter().map(|g| &g.member.endpoint))
    {
        eventually(endpoint, || async {
            endpoint.space_info(t.space).await.unwrap().cursor >= tip
        })
        .await;
    }
}

/// Queue `command` from `member` and wait only until the sequencer has it.
async fn sequenced(
    member: &common::Member,
    client: &rtk_sdk::BrokerClient,
    t: &Team,
    command: CallCommand,
) {
    let id = member
        .endpoint
        .call_command(t.space, t.thread, command)
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
}

#[tokio::test]
async fn a_newcomer_holds_the_members_state_when_its_committer_falls_silent_once_the_welcome_is_out()
 {
    let t = Team::new().await;
    t.grant(t.b.principal, "invite").await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    // B admits C, and hears nothing more from the moment its Welcome is out.
    let c = t.enroll(15003, &[]).await;
    let welcome = t.welcome_for(&t.b, &t.bc, &c.member).await;
    t.gate_b.hold();
    c.member.endpoint.accept_welcome(welcome).await.unwrap();
    t.confirmed(&c.member).await;
    agree(&[&t.a.endpoint, &c.member.endpoint], message).await;
    // A's human confirms the larger audience (§4.3); then A confers call:join, and C's join is
    // valid where A applies it.
    t.confirm_growth_of(&t.a).await;
    let hearing = [&t.a, &c.member];
    t.rights_heard_by(c.member.principal, false, true, &hearing)
        .await;
    let join = t.join_command(&c.member, message).await;
    sequenced(&c.member, &c.client, &t, join).await;
    for endpoint in [&t.a.endpoint, &c.member.endpoint] {
        eventually(endpoint, || async {
            endpoint
                .call_session(message)
                .await
                .unwrap()
                .call
                .participants()
                .contains_key(&c.member.device)
        })
        .await;
    }
    agree(&[&t.a.endpoint, &c.member.endpoint], message).await;
    t.gate_b.release();
    c.close().await;
    t.close().await;
}

/// A committer lies about the speaking policy, and swears to it, while the only other holder is
/// away. The newcomer's label does not rely on it meanwhile (LR-17), nobody confirms it, and the
/// other holder's return ends it.
#[tokio::test]
async fn a_false_speaking_policy_is_not_relied_on_and_does_not_survive_the_other_holder() {
    use rtk_sdk::{StateConfirmation, calls::SpeakingPolicy};
    use rtk_types::Generation;
    let t = Team::new().await;
    t.command(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation: Generation(0),
            mode: SpeakingMode::Visible,
        },
    )
    .await;
    // A tells C that nobody's speaking is visible.
    let speaking = SpeakingPolicy {
        mode: SpeakingMode::Hidden,
        generation: Generation(9),
    };
    let lie = rtk_sdk::FalseState {
        speaking: Some(speaking),
        ..Default::default()
    };
    t.a.endpoint.falsify_state(t.space, lie).await.unwrap();
    t.gate_b.hold();
    let c = t.enroll(15003, &[]).await;
    let welcome = t.welcome_for(&t.a, &t.ac, &c.member).await;
    c.member.endpoint.accept_welcome(welcome).await.unwrap();
    let sworn = t.a.endpoint.false_anchor(t.space).await.unwrap();
    let sworn = t.send_control(&t.a, "rtk-sdk.state-anchor/1", sworn).await;
    let sworn = t.ac.wait_accepted(sworn, WAIT).await.unwrap();
    eventually(&c.member.endpoint, || async {
        c.member.endpoint.space_info(t.space).await.unwrap().cursor >= sworn
    })
    .await;
    // C works with what it was told and says that only A vouches for it.
    let told = c
        .member
        .endpoint
        .call_speaking_policy(t.space)
        .await
        .unwrap();
    assert_eq!(told.generation, Generation(9));
    assert!(matches!(
        c.member.endpoint.state_confirmation(t.space).await.unwrap(),
        StateConfirmation::Unchecked { source, .. } if source == t.a.principal
    ));
    assert!(
        speaking_shown(&c.member, t.space).await,
        "the label allows for what nobody has confirmed"
    );
    t.gate_b.release();
    for member in [&t.b, &c.member] {
        eventually(&member.endpoint, || async { t.contradicted(member).await }).await;
    }
    c.close().await;
    t.close().await;
}

/// Whether `member`'s label of `space` says that speaking activity is visible to the forwarder.
async fn speaking_shown(member: &common::Member, space: rtk_types::SpaceId) -> bool {
    member
        .endpoint
        .space_inventories(space)
        .await
        .unwrap()
        .combinations
        .reductions
        .iter()
        .any(|reduction| reduction.id.to_string() == "LR-17")
}

#[tokio::test]
async fn the_welcome_carries_no_call_state_in_the_clear() {
    let t = Team::new().await;
    let message = t.start().await;
    let call = t.a.endpoint.call_session(message).await.unwrap().call.id();
    let c = t.enroll(15003, &[]).await;
    let welcome = t.welcome_for(&t.a, &t.ac, &c.member).await;
    // What the broker relays (the join register keeps it for days) holds neither the call nor
    // the announcement that names it.
    let relayed = rtk_codec::to_vec(&welcome).unwrap();
    let contains = |needle: &[u8]| relayed.windows(needle.len()).any(|w| w == needle);
    assert!(!contains(&call.0));
    assert!(!contains(message.header_digest.as_bytes()));
    c.member.endpoint.accept_welcome(welcome).await.unwrap();
    t.confirmed(&c.member).await;
    agree(&[&t.a.endpoint, &c.member.endpoint], message).await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn calls_need_a_space_that_requires_call_sframe() {
    let t = Team::new().await;
    let other =
        t.a.endpoint
            .create_space(
                t.pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
    let thread = t.a.endpoint.space_info(other).await.unwrap().main_thread;
    let refused =
        t.a.endpoint
            .call_command(
                other,
                thread,
                CallCommand::SpeakingMode {
                    generation: rtk_types::Generation(0),
                    mode: SpeakingMode::Visible,
                },
            )
            .await
            .unwrap_err()
            .outcome();
    assert_eq!(refused.to_string(), "unsupported-requirement:call.sframe");
    assert_eq!(
        t.a.endpoint
            .call_speaking_policy(other)
            .await
            .unwrap_err()
            .outcome(),
        refused
    );
    t.close().await;
}

#[tokio::test]
async fn honest_controls_racing_admissions_contradict_nobody() {
    use rtk_types::Generation;
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    // A mute and a policy compare-and-set go out while C is admitted; a revocation of B's
    // call:join while D is. Whatever lands between each Add and its anchor, the anchor names
    // the state at the start of its epoch, which nothing in the epoch changes.
    let mute =
        t.b.endpoint
            .call_command(
                t.space,
                t.thread,
                CallCommand::Mute {
                    announcement: message,
                    device: t.b.device,
                    muted: true,
                },
            )
            .await
            .unwrap();
    let mode =
        t.a.endpoint
            .call_command(
                t.space,
                t.thread,
                CallCommand::SpeakingMode {
                    generation: Generation(0),
                    mode: SpeakingMode::Visible,
                },
            )
            .await
            .unwrap();
    let c = t.admit_unconfirmed(15003, &[]).await;
    let _ = t.bc.wait_accepted(mute, WAIT).await;
    let _ = t.ac.wait_accepted(mode, WAIT).await;
    let (hearing, earlier) = ([&t.a], [&c]);
    let (_, d) = tokio::join!(
        t.rights_heard_by(t.b.principal, false, false, &hearing),
        async {
            let d = t.enroll(15004, &earlier).await;
            join_beside_a_change(&t.a, &t.ac, &d.member, t.space).await;
            d
        }
    );
    let tip = t.tip().await;
    for member in [&t.a, &t.b, &c.member, &d.member] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(t.space).await.unwrap().cursor >= tip
        })
        .await;
        assert!(!t.contradicted(member).await);
    }
    t.confirmed(&c.member).await;
    t.confirmed(&d.member).await;
    agree(
        &[
            &t.a.endpoint,
            &t.b.endpoint,
            &c.member.endpoint,
            &d.member.endpoint,
        ],
        message,
    )
    .await;
    // The revocation took B out of the call at every member.
    assert!(
        !d.member
            .endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&t.b.device)
    );
    d.close().await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_member_that_never_recorded_the_recorders_posture_holds_the_same_recordings() {
    use rtk_crypto::KeyStore;
    use rtk_proto::*;
    let t = Team::new().await;
    let message = t.start().await;
    // C knows A's and B's identity facts, but was never given A's device posture; B admits it.
    t.grant(t.b.principal, "invite").await;
    let c = t.enroll_without_postures(15003).await;
    let welcome = t.welcome_for(&t.b, &t.bc, &c.member).await;
    c.member.endpoint.accept_welcome(welcome).await.unwrap();
    t.confirmed(&c.member).await;
    t.confirm_growth_of(&t.a).await;
    t.command(&t.a, &t.ac, t.join_command(&t.a, message).await)
        .await;
    let id =
        t.a.endpoint
            .propose_call_recording(message, t.a.principal)
            .await
            .unwrap();
    let rendered = t.a.endpoint.proposal(id).await.unwrap();
    let key =
        t.a.keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: id,
            class: CeremonyClass::DestinationGrowth,
            decision: CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: CeremonyChannel::SeparateDevice,
            device: t.a.device,
            confirmed_at: t.pki.now(),
        },
        &key,
    )
    .unwrap();
    let announced =
        t.a.endpoint
            .approve_with_ceremony(id, confirmation)
            .await
            .unwrap();
    t.ac.wait_accepted(announced, WAIT).await.unwrap();
    for endpoint in [&t.a.endpoint, &t.b.endpoint, &c.member.endpoint] {
        eventually(endpoint, || async {
            endpoint
                .call_session(message)
                .await
                .unwrap()
                .recordings
                .contains_key(&t.a.device)
        })
        .await;
    }
    // The next admission's anchor finds every member holding the same state (B admits D: C
    // checks a commit against its committer's posture too).
    let d = t.enroll(15004, &[&c]).await;
    let welcome = t.welcome_for(&t.b, &t.bc, &d.member).await;
    d.member.endpoint.accept_welcome(welcome).await.unwrap();
    t.confirmed(&d.member).await;
    let tip = t.tip().await;
    for member in [&t.a, &t.b, &c.member, &d.member] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(t.space).await.unwrap().cursor >= tip
        })
        .await;
    }
    for member in [&t.a, &t.b, &c.member, &d.member] {
        assert!(!t.contradicted(member).await);
    }
    agree(
        &[
            &t.a.endpoint,
            &t.b.endpoint,
            &c.member.endpoint,
            &d.member.endpoint,
        ],
        message,
    )
    .await;
    d.close().await;
    c.close().await;
    t.close().await;
}

/// Members know different devices of a principal that are not in the group, and hear of a
/// revocation at different times. A confirmed the recording on such a device: B believes it
/// revoked, C never heard of it, and both are told that A records, as A is.
#[tokio::test]
async fn a_recording_confirmed_on_a_device_not_everybody_knows_is_shown_to_everybody() {
    use rtk_crypto::KeyStore;
    use rtk_proto::*;
    let mut t = Team::new().await;
    let message = t.start().await;
    let c = t.admit(15003, &[]).await;
    t.command(&t.a, &t.ac, t.join_command(&t.a, message).await)
        .await;
    let tablet = t.a.link_device(&t.pki, 15005).await;
    let posture = tablet.endpoint.posture(tablet.device).await.unwrap();
    t.a.endpoint.record_posture(posture.unwrap()).await.unwrap();
    let key = tablet
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    t.b.endpoint
        .record_principal(t.a.facts.clone())
        .await
        .unwrap();
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: t.a.principal,
        device: tablet.device,
        removed_at: t.pki.now(),
    };
    t.b.endpoint
        .record_device_removal(Signed::sign(removal, &key).unwrap(), key.verifying_key())
        .await
        .unwrap();
    let id =
        t.a.endpoint
            .propose_call_recording(message, t.a.principal)
            .await
            .unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: id,
            class: CeremonyClass::DestinationGrowth,
            decision: CeremonyDecision::Confirm,
            rendered: t.a.endpoint.proposal(id).await.unwrap().digest,
            channel: CeremonyChannel::SeparateDevice,
            device: tablet.device,
            confirmed_at: t.pki.now(),
        },
        &key,
    )
    .unwrap();
    let announced =
        t.a.endpoint
            .approve_with_ceremony(id, confirmation)
            .await
            .unwrap();
    let seq = t.ac.wait_accepted(announced, WAIT).await.unwrap();
    let members = [&t.a, &t.b, &c.member];
    for member in members {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(t.space).await.unwrap().cursor >= seq
        })
        .await;
        let state = member.endpoint.call_session(message).await.unwrap();
        assert!(state.recordings.contains_key(&t.a.device));
    }
    let d = t.admit_unconfirmed(15004, &[&c]).await;
    t.confirmed(&d.member).await;
    for member in members {
        assert!(!t.contradicted(member).await);
    }
    d.close().await;
    c.close().await;
    t.close().await;
}

/// A confers a right, and admits C only once it hears that the first was sequenced: until then it
/// would judge C by what the change replaces. B follows both.
#[tokio::test]
async fn a_right_conferred_while_the_same_member_admits_somebody_holds_nobody_back() {
    let t = Team::new().await;
    let c = t.enroll(15003, &[]).await;
    let invited = t.a.endpoint.invite(t.space, c.member.principal).await;
    let offer = match c
        .member
        .endpoint
        .consider_invitation(invited.unwrap())
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&c.member, t.space).await,
        rtk_sdk::JoinDecision::Declined => panic!("the invitee's manifest allows the join"),
    };
    t.gate.hold();
    let before = t.sequenced_by(t.a.device).await.len();
    t.queue_rights(t.b.principal, &[("call:join", true)]).await;
    t.ac.flush();
    eventually(&t.b.endpoint, || async {
        t.sequenced_by(t.a.device).await.len() > before
    })
    .await;
    let early = t.a.endpoint.admit(offer.clone()).await;
    assert_eq!(early.unwrap_err().outcome(), Outcome::CasConflict);
    t.gate.release();
    t.settled().await;
    let pending = t.a.endpoint.admit(offer).await.unwrap();
    t.ac.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = t.a.endpoint.welcome(pending).await.unwrap();
    c.member.endpoint.accept_welcome(welcome).await.unwrap();
    t.settled().await;
    t.confirmed(&c.member).await;
    assert!(!t.contradicted(&t.b).await);
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_control_that_skips_part_of_the_roster_is_void_for_every_receiver() {
    use rtk_proto::{Audience, ControlPayload, Payload};
    let t = Team::new().await;
    let mut compose = rtk_sdk::Compose::new(
        t.space,
        t.thread,
        Payload::Control(ControlPayload::Domain {
            name: "rtk-sdk.call/1".into(),
            body: rtk_codec::to_vec(&CallCommand::Start {
                id: CallId([5; 16]),
                forwarder: "127.0.0.1:41001".parse().unwrap(),
                forwarded_by: None,
                bandwidth: Bandwidth {
                    downlink_bps: 160_000,
                    stream_bps: 80_000,
                },
                mode: SpeakingMode::Hidden,
            })
            .unwrap(),
        }),
    );
    compose.audience = Audience::Principals([t.a.principal].into());
    let id = t.a.endpoint.send(compose).await.unwrap();
    assert_eq!(
        t.ac.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert!(t.a.endpoint.call_sessions().await.unwrap().is_empty());
    t.close().await;
}

#[test]
fn call_policy_control_has_a_pinned_canonical_layout() {
    // RCE sorts encoded keys: the length-prefixed four-byte mode precedes generation.
    let bytes = b"\x0cSpeakingMode\x02\x04mode\x06Hidden\x0ageneration\x01";
    let command = CallCommand::SpeakingMode {
        generation: rtk_types::Generation(1),
        mode: SpeakingMode::Hidden,
    };
    assert_eq!(rtk_codec::to_vec(&command).unwrap(), bytes);
    let decoded: CallCommand = rtk_codec::from_slice(bytes).unwrap();
    assert_eq!(rtk_codec::to_vec(&decoded).unwrap(), bytes);
}

#[tokio::test]
async fn a_speaker_goes_quiet_while_a_mute_is_missing() {
    use rtk_sdk::calls::CallStanding;
    let t = Team::new().await;
    let announcement = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, announcement).await)
        .await;
    let standing = async || t.b.endpoint.call_standing(announcement).await.unwrap();
    assert_eq!(standing().await, CallStanding::Speaking);
    t.gate_b.hold();
    let mute = |muted| CallCommand::Mute {
        announcement,
        device: t.b.device,
        muted,
    };
    let sent =
        t.a.endpoint
            .call_command(t.space, t.thread, mute(true))
            .await
            .unwrap();
    let seq = t.ac.wait_accepted(sent, WAIT).await.unwrap();
    let cursor = t.b.endpoint.space_info(t.space).await.unwrap().cursor;
    for mut item in t._broker.log(t.space).await {
        if item.annotation.statement.seq > cursor {
            if item.annotation.statement.seq == seq {
                item.mls.clear();
            }
            t.b.endpoint.process_delivery(item).await.unwrap();
        }
    }
    assert_eq!(
        standing().await,
        CallStanding::Listening {
            outcome: Outcome::PolicyInputStale,
            proposal: None
        }
    );
    let media = t.b.endpoint.prepare_call_media(announcement).await;
    assert_eq!(media.err().unwrap().outcome(), Outcome::PolicyInputStale);
    t.gate_b.release();
    t.b.endpoint.request_state_confirmations().await.unwrap();
    eventually(&t.b.endpoint, || async {
        standing().await == CallStanding::Muted
    })
    .await;
    t.command(&t.a, &t.ac, mute(false)).await;
    assert_eq!(standing().await, CallStanding::Speaking);
    t.close().await;
}

/// An administrator mutes B. B does not unmute itself, and comes back muted when it leaves and joins
/// again, until the administrator lets it speak. A mute of its own B lifts itself.
#[tokio::test]
async fn an_administrators_mute_holds_until_an_administrator_lifts_it() {
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    let join = t.join_command(&t.b, message).await;
    t.command(&t.b, &t.bc, join).await;
    let mute = |muted| CallCommand::Mute {
        announcement: message,
        device: t.b.device,
        muted,
    };
    let muted = async || {
        t.settled().await;
        let mut shown = Vec::new();
        for member in [&t.a, &t.b] {
            let state = member.endpoint.call_session(message).await.unwrap();
            shown.push(state.muted.contains(&t.b.device));
        }
        assert_eq!(shown[0], shown[1]);
        shown[0]
    };
    t.command(&t.b, &t.bc, mute(true)).await;
    t.command(&t.b, &t.bc, mute(false)).await;
    assert!(!muted().await);

    t.command(&t.a, &t.ac, mute(true)).await;
    t.raw(&t.b, &t.bc, mute(false), Outcome::PolicyDenied).await;
    let leave = CallCommand::Leave {
        announcement: message,
    };
    t.command(&t.b, &t.bc, leave).await;
    let join = t.join_command(&t.b, message).await;
    t.command(&t.b, &t.bc, join).await;
    assert!(muted().await);
    t.command(&t.a, &t.ac, mute(false)).await;
    assert!(!muted().await);
    t.close().await;
}

/// B starts the space's one call and then loses `call:start`. The call ends at every member at that
/// position, and A can start another.
#[tokio::test]
async fn a_starter_that_may_start_no_call_keeps_none() {
    let t = Team::new().await;
    t.rights(t.b.principal, true, true).await;
    let id =
        t.b.endpoint
            .call_command(t.space, t.thread, start_command())
            .await
            .unwrap();
    t.bc.wait_accepted(id, WAIT).await.unwrap();
    let message = t.b.endpoint.sent_ref(id).await.unwrap();
    t.settled().await;
    let running = async |member: &Member| {
        let state = member.endpoint.call_session(message).await.unwrap();
        state.call.is_active()
    };
    assert!(running(&t.a).await && running(&t.b).await);
    t.rights(t.b.principal, false, true).await;
    t.settled().await;
    assert!(!running(&t.a).await && !running(&t.b).await);
    t.start().await;
    t.close().await;
}

/// A transport may already be carrying the start. Withdrawing it now would fork the chain.
#[tokio::test]
async fn an_exported_start_cannot_be_withdrawn() {
    let mut t = Team::new().await;
    t.rights(t.b.principal, true, true).await;
    let (space, thread) = (t.space, t.thread);
    let away = std::mem::replace(&mut t.bc, t.ac.clone());
    let Ok(away) = std::sync::Arc::try_unwrap(away) else {
        panic!("nobody else holds B's client");
    };
    // Its driver has to be gone, or it can still hand the start to the sequencer.
    away.close().await;
    let start = t.b.endpoint.call_command(space, thread, start_command());
    let start = start.await.unwrap();
    let batch = t.b.endpoint.outbox_batch(128).await.unwrap();
    assert!(batch.iter().any(|(id, _)| *id == start));
    assert!(!t.b.endpoint.withdraw_call_start(start).await.unwrap());
    t.bc = std::sync::Arc::new(BrokerClient::start(
        t.b.endpoint.clone(),
        t._broker.connector(),
    ));
    t.bc.wait_accepted(start, WAIT).await.unwrap();
    t.close().await;
}

/// B's start never leaves its device, and B is told that it failed. It does not ring once the
/// sequencer is there again.
#[tokio::test]
async fn a_start_given_up_on_rings_nowhere_later() {
    let mut t = Team::new().await;
    t.rights(t.b.principal, true, true).await;
    let before = t.sequenced_by(t.b.device).await.len();
    let (space, thread) = (t.space, t.thread);
    let away = std::mem::replace(&mut t.bc, t.ac.clone());
    let Ok(away) = std::sync::Arc::try_unwrap(away) else {
        panic!("nobody else holds B's client");
    };
    // Its driver has to be gone, or it can still hand the start to the sequencer.
    away.close().await;
    let start = t.b.endpoint.call_command(space, thread, start_command());
    let start = start.await.unwrap();
    assert!(t.b.endpoint.withdraw_call_start(start).await.unwrap());
    assert!(!t.b.endpoint.withdraw_call_start(start).await.unwrap());
    t.b.reopen(&t.pki).await;
    let back = BrokerClient::start(t.b.endpoint.clone(), t._broker.connector());
    t.bc = std::sync::Arc::new(back);
    let said = t.b.endpoint.send_text(space, thread, "hello".into()).await;
    t.bc.wait_accepted(said.unwrap(), WAIT).await.unwrap();
    assert_eq!(t.sequenced_by(t.b.device).await.len(), before + 1);
    assert_eq!(
        t.b.endpoint.outbox_status(start).await.unwrap(),
        rtk_sdk::OutboxStatus::Failed(Outcome::TimedOut)
    );
    t.settled().await;
    assert!(!t.contradicted(&t.a).await);
    t.close().await;
}

#[tokio::test]
async fn external_forwarding_requires_a_durable_disclosure_before_connection() {
    let t = Team::new().await;
    let operator: rtk_types::OperatingParty = "outside relay".parse().unwrap();
    let mut start = start_command();
    let CallCommand::Start {
        id, forwarded_by, ..
    } = &mut start
    else {
        unreachable!()
    };
    let dir = rtk_testkit::private_tempdir().unwrap();
    let settings = rtk_calls::service::Settings {
        operator: operator.clone(),
        address: "127.0.0.1".parse().unwrap(),
        bind: "127.0.0.1".parse().unwrap(),
        port: 41001,
        media_ports: None,
    };
    rtk_calls::service::init(dir.path(), &settings).unwrap();
    let grant = rtk_calls::service::grant(dir.path(), "owner").unwrap();
    *forwarded_by = Some(Box::new(
        rtk_calls::service::Access::parse(&grant)
            .unwrap()
            .logging()
            .clone(),
    ));
    let nonce = *id;
    let endpoint = &t.a.endpoint;
    let db = rusqlite::Connection::open(&t.a.db).unwrap();
    db.execute_batch(
        "CREATE TRIGGER refuse_forwarding BEFORE INSERT ON exposure_marks
        BEGIN SELECT RAISE(ABORT, 'ledger unavailable'); END;",
    )
    .unwrap();
    assert!(
        endpoint
            .prepare_call_forwarder(t.space, nonce, operator.clone())
            .await
            .is_err()
    );
    assert!(
        endpoint
            .call_command(t.space, t.thread, start.clone())
            .await
            .is_err()
    );
    assert!(
        endpoint
            .disclosures(t.space, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    db.execute_batch("DROP TRIGGER refuse_forwarding").unwrap();

    endpoint
        .prepare_call_forwarder(t.space, nonce, operator)
        .await
        .unwrap();
    let before = endpoint.disclosures(t.space, None, 10).await.unwrap();
    assert_eq!(before.len(), 1);
    assert!(t._broker.evidence_entries(t.space).await.iter().any(|entry| {
        matches!(rtk_proto::EvidenceEvent::from_body(entry.body()), Ok(rtk_proto::EvidenceEvent::Attempt(event)) if event.disclosure() == Some(&before[0].intent))
    }));
    assert_eq!(
        before[0].intent.statement.path,
        rtk_proto::DisclosurePath::CallForwarding(nonce.0)
    );
    t.command(&t.a, &t.ac, start).await;
    assert_eq!(
        endpoint.disclosures(t.space, None, 10).await.unwrap(),
        before
    );
    eventually(&t.b.endpoint, || async {
        t.b.endpoint
            .disclosures(t.space, None, 10)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.intent == before[0].intent)
    })
    .await;
    t.close().await;
}

/// Reopening the database loses the process that owned the forwarder.
/// Neither an unsent start nor one whose export has an unknown outcome
/// may be sent by the new process. Only the former may be unlinked.
#[tokio::test]
async fn reopening_an_endpoint_never_redials_a_lost_forwarder() {
    use rtk_sdk::OutboxStatus;
    use rtk_types::WakeLevel;
    use std::sync::Arc;

    for exported in [false, true] {
        let mut t = Team::new().await;
        t.rights(t.b.principal, true, true).await;
        let away = std::mem::replace(&mut t.bc, t.ac.clone());
        let Ok(away) = Arc::try_unwrap(away) else {
            panic!("client still shared")
        };
        away.close().await;
        let before = t.sequenced_by(t.b.device).await.len();
        let id =
            t.b.endpoint
                .call_start(
                    t.space,
                    t.thread,
                    start_command(),
                    WakeLevel::Normal,
                    Default::default(),
                )
                .await
                .unwrap();
        if exported {
            assert!(
                t.b.endpoint
                    .outbox_batch(128)
                    .await
                    .unwrap()
                    .iter()
                    .any(|(at, _)| *at == id)
            );
        }
        // No clean shutdown, cancellation or flush before reopening.
        t.b.reopen(&t.pki).await;
        let expected = if exported {
            Outcome::OutcomeUnknown { reason: None }
        } else {
            Outcome::TimedOut
        };
        assert_eq!(
            t.b.endpoint.outbox_status(id).await.unwrap(),
            OutboxStatus::Failed(expected.clone())
        );
        assert!(
            !t.b.endpoint
                .outbox_batch(128)
                .await
                .unwrap()
                .iter()
                .any(|(at, _)| *at == id)
        );
        t.bc = Arc::new(BrokerClient::start(
            t.b.endpoint.clone(),
            t._broker.connector(),
        ));
        t.bc.connected(WAIT).await.unwrap();
        assert_eq!(
            t.bc.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
            expected
        );
        if !exported {
            let next =
                t.b.endpoint
                    .send_text(t.space, t.thread, "still connected".into())
                    .await
                    .unwrap();
            t.bc.wait_accepted(next, WAIT).await.unwrap();
        }
        t.settled().await;
        assert_eq!(
            t.sequenced_by(t.b.device).await.len(),
            before + usize::from(!exported)
        );
        assert!(t.a.endpoint.call_sessions().await.unwrap().is_empty());
        t.close().await;
    }
}

/// §6.14, §4.1. Two people whose devices have one number are two participants of a call. With one
/// place in it they would send under the same keys, and the end of one would be the other's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_people_with_one_device_number_are_two_participants() {
    let mut world = world::world().await;
    let alice = world.alice.endpoint.clone();
    let space = alice
        .create_named_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
            fixture::calls_space("calls"),
        )
        .await
        .unwrap();
    alice.publish_space(&world.client, space).await.unwrap();
    world.client.register_endpoint_state().await.unwrap();
    world.client.flush();
    world.pki.same_number = Some([65; 16]);
    let (first, first_client) = world::second_member(&world, space, 15_640).await;
    let (second, second_client) = world::second_member(&world, space, 15_641).await;
    assert_eq!(first.device, second.device);
    let all_read = async |seq| {
        for member in [&world.alice, &first, &second] {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(space).await.unwrap().cursor >= seq
            })
            .await;
        }
    };
    for member in [&world.alice, &first, &second] {
        let held = alice.authority_view(space, member.principal).await.unwrap();
        let mut rights = held.rights;
        for right in ["call:start", "call:join"] {
            rights.insert(rtk_policy::Right::new(right).unwrap());
        }
        let rules = rtk_sdk::AuthorityRules {
            rights: Some(rights),
            ..Default::default()
        };
        let given = alice.publish_authority(space, member.principal, rules);
        let given = world.client.wait_accepted(given.await.unwrap(), WAIT).await;
        all_read(given.unwrap()).await;
    }
    let thread = alice.space_info(space).await.unwrap().main_thread;
    let started = alice.call_command(space, thread, start_command()).await;
    let started = started.unwrap();
    let seq = world.client.wait_accepted(started, WAIT).await.unwrap();
    all_read(seq).await;
    let call = alice.sent_ref(started).await.unwrap();

    for (member, client) in [(&first, &first_client), (&second, &second_client)] {
        let join = fixture::join_command(member, call).await;
        let joined = member.endpoint.call_command(space, thread, join).await;
        let seq = client.wait_accepted(joined.unwrap(), WAIT).await.unwrap();
        all_read(seq).await;
    }
    let places = [
        first.device,
        rtk_proto::qualified_device(second.principal, second.device),
    ];
    for member in [&world.alice, &first, &second] {
        let seen = member.endpoint.call_session(call).await.unwrap();
        let participants: Vec<_> = seen.call.participants().keys().copied().collect();
        let mut expected = places.to_vec();
        expected.sort();
        assert_eq!(participants, expected);
    }
    for (member, client, place) in [
        (&first, &first_client, places[0]),
        (&second, &second_client, places[1]),
    ] {
        let seen = member.endpoint.call_session(call).await.unwrap();
        assert_eq!(seen.own_place(), Some(place));
        assert!(!seen.is_own(if place == places[0] {
            places[1]
        } else {
            places[0]
        }));
        let keys = member.endpoint.prepare_call_media(call).await.unwrap();
        assert_eq!(keys.context().own_device, place);
        assert_eq!(keys.context().members.len(), 3);
        // The one who leaves is gone from it, and the other goes on.
        if place == places[0] {
            let leave = CallCommand::Leave { announcement: call };
            let left = member.endpoint.call_command(space, thread, leave).await;
            let seq = client.wait_accepted(left.unwrap(), WAIT).await.unwrap();
            all_read(seq).await;
            let seen = alice.call_session(call).await.unwrap();
            let still: Vec<_> = seen.call.participants().keys().copied().collect();
            assert_eq!(still, [places[1]]);
        }
    }
    for client in [first_client, second_client] {
        client.stop().await.unwrap();
    }
    world::shutdown(world).await;
}
