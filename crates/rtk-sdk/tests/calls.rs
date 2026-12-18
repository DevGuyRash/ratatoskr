//! Sequenced calls through the endpoint public API (PRD §6.14, §25 B4, Appendix A).
#![cfg(feature = "calls")]
mod common;
use common::{WAIT, eventually};
#[path = "common/calls.rs"]
mod fixture;
use fixture::Team;
use rtk_calls::{
    machine::{Bandwidth, CallId, SpeakingMode, StreamInstance},
    signaling::Sdp,
};
use rtk_sdk::calls::CallCommand;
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
    let visible = |endpoint: &rtk_sdk::Endpoint| {
        let endpoint = endpoint.clone();
        let space = t.space;
        async move {
            endpoint
                .space_inventories(space)
                .await
                .unwrap()
                .combinations
                .reductions
                .iter()
                .any(|r| r.id.to_string() == "LR-17")
        }
    };
    // Admitted, the newcomer reads its label before it holds the policy: hidden speaking.
    let c = t.admit_unconfirmed(15003, &[]).await;
    assert!(!visible(&c.member.endpoint).await);
    // Once the members have vouched for the policy, its label follows it as the others' does.
    t.catch_up_and_confirm().await;
    t.synchronized(&c).await;
    assert!(visible(&c.member.endpoint).await);
    assert!(visible(&t.a.endpoint).await);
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
    ))
    .unwrap()
}
/// Wait until `endpoint` holds the call `message` announced.
async fn holds(endpoint: &rtk_sdk::Endpoint, message: rtk_types::MessageRef) {
    eventually(endpoint, || async {
        endpoint.call_session(message).await.is_ok()
    })
    .await;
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

/// The synchronization messages are internal to the endpoint, so a test that forges one writes
/// the same record by hand.
#[derive(serde::Serialize)]
enum Forged {
    Request,
    State {
        request: rtk_types::Seq,
        state: Box<ForgedState>,
    },
}
#[derive(serde::Serialize)]
struct ForgedState {
    call: Option<ForgedCall>,
    policy: rtk_sdk::calls::SpeakingPolicy,
    unsynced: std::collections::BTreeMap<rtk_types::DeviceId, rtk_types::Seq>,
    since: std::collections::BTreeMap<rtk_types::PrincipalId, rtk_types::Seq>,
}
#[derive(serde::Serialize)]
struct ForgedCall {
    announcement: rtk_types::MessageRef,
    call: rtk_calls::machine::Call,
    forwarder: std::net::SocketAddr,
    thread: rtk_types::ThreadId,
    muted: std::collections::BTreeSet<rtk_types::DeviceId>,
    recordings: std::collections::BTreeMap<rtk_types::DeviceId, rtk_proto::LedgerId>,
}
const SYNC: &str = "rtk-sdk.call-sync/1";
const CONTROL: &str = "rtk-sdk.call/1";
fn request_body() -> Vec<u8> {
    rtk_codec::to_vec(&Forged::Request).unwrap()
}
/// A state `member` could vouch for the request `request` of `newcomer`: no call, and the
/// speaking policy `generation` set to visible.
fn false_vote(
    newcomer: rtk_types::DeviceId,
    request: rtk_types::Seq,
    call: Option<ForgedCall>,
    generation: u64,
) -> Vec<u8> {
    rtk_codec::to_vec(&Forged::State {
        request,
        state: Box::new(ForgedState {
            call,
            policy: rtk_sdk::calls::SpeakingPolicy {
                mode: SpeakingMode::Visible,
                generation: rtk_types::Generation(generation),
            },
            unsynced: [(newcomer, rtk_types::Seq(1))].into(),
            since: Default::default(),
        }),
    })
    .unwrap()
}
/// A start `roster[0]` made in `space` at `epoch` over `roster`, as a vote would carry it.
fn forged_call(
    space: rtk_types::SpaceId,
    epoch: u64,
    roster: &[rtk_types::DeviceId],
    announcement: rtk_types::MessageRef,
    thread: rtk_types::ThreadId,
) -> ForgedCall {
    let call = rtk_calls::machine::Call::start(
        rtk_calls::machine::Authority {
            device: roster[0],
            start: true,
            join: true,
            administer: false,
        },
        rtk_calls::machine::StartCall {
            id: CallId([3; 16]),
            space,
            roster: roster.iter().copied().collect(),
            epoch,
            bandwidth: Bandwidth {
                downlink_bps: 160_000,
                stream_bps: 80_000,
            },
            mode: SpeakingMode::Hidden,
        },
    )
    .unwrap();
    ForgedCall {
        announcement,
        call,
        forwarder: "127.0.0.1:41001".parse().unwrap(),
        thread,
        muted: Default::default(),
        recordings: Default::default(),
    }
}
fn driven_clock() -> std::sync::Arc<rtk_env::ManualClock> {
    use rtk_env::Clock;
    std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::SystemClock.now()))
}
fn seconds(s: u64) -> rtk_types::DurationMs {
    rtk_types::DurationMs::from_secs(s)
}
/// The position of the first request `device` sequenced, once it has.
async fn requested(t: &Team, device: rtk_types::DeviceId) -> rtk_types::Seq {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(seq) = t.sequenced_by(device).await.first().copied() {
                return seq;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the newcomer asked")
}
/// The members agree on the call and on the policy, and `c` is one of them.
async fn all_agree(t: &Team, c: &fixture::Guest, message: rtk_types::MessageRef) {
    holds(&c.member.endpoint, message).await;
    agree(&[&t.a.endpoint, &t.b.endpoint, &c.member.endpoint], message).await;
}

#[tokio::test]
async fn until_a_device_holds_the_call_state_it_refuses_every_call_operation() {
    let t = Team::new().await;
    let message = t.start().await;
    // Admitted, and nobody has asked for the call yet, so no barrier stands anywhere: only the
    // device's own lack of the call state refuses.
    let c = t.admit_without_asking(15003, &[]).await;
    let e = &c.member.endpoint;
    assert!(!e.call_synchronized(t.space).await.unwrap());
    let refused = |outcome: rtk_types::Outcome| assert_eq!(outcome, Outcome::PolicyInputStale);
    refused(e.call_session(message).await.err().unwrap().outcome());
    refused(e.call_speaking_policy(t.space).await.unwrap_err().outcome());
    refused(e.prepare_call_media(message).await.err().unwrap().outcome());
    refused(e.call_epoch_keys(message).await.err().unwrap().outcome());
    refused(
        e.propose_call_recording(message, c.member.principal)
            .await
            .unwrap_err()
            .outcome(),
    );
    refused(
        e.call_command(
            t.space,
            t.thread,
            CallCommand::End {
                announcement: message,
            },
        )
        .await
        .unwrap_err()
        .outcome(),
    );
    // It asks and the members vouch (B's human confirms the larger audience first), and the
    // device holds the call.
    fixture::ask(&c.member).await;
    t.catch_up_and_confirm().await;
    t.synchronized(&c).await;
    assert!(e.call_synchronized(t.space).await.unwrap());
    all_agree(&t, &c, message).await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn call_controls_are_void_for_every_member_while_a_synchronization_is_open() {
    let t = Team::new().await;
    let message = t.start().await;
    let c = t.admit_unconfirmed(15003, &[]).await;
    // The newcomer asked and A vouched; B has not, so the barrier stays open.
    requested(&t, c.member.device).await;
    t.settled().await;
    let join = t.join_command(&t.a, message).await;
    assert_eq!(
        t.a.endpoint
            .call_command(t.space, t.thread, join.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    t.raw(&t.a, &t.ac, join.clone(), Outcome::PolicyInputStale)
        .await;
    // Once it completes, the same control applies, and the newcomer holds the call with it.
    t.catch_up_and_confirm().await;
    t.synchronized(&c).await;
    t.command(&t.a, &t.ac, join).await;
    eventually(&c.member.endpoint, || async {
        c.member
            .endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&t.a.device)
    })
    .await;
    all_agree(&t, &c, message).await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_synchronized_member_cannot_open_a_barrier() {
    let t = Team::new().await;
    let message = t.start().await;
    t.raw_control(&t.b, &t.bc, SYNC, request_body(), Outcome::PolicyDenied)
        .await;
    // Nothing is held up: a call control applies at once.
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    t.close().await;
}

#[tokio::test]
async fn a_synchronization_that_skips_part_of_the_roster_is_void() {
    let t = Team::new().await;
    let c = t.admit_unconfirmed(15003, &[]).await;
    let id = t
        .send_control_to(&c.member, SYNC, request_body(), [c.member.principal].into())
        .await;
    assert_eq!(
        c.client
            .wait_accepted(id, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    c.close().await;
    t.close().await;
}

/// The adversarial case of the review: a correctly addressed, request-bound state that is false
/// is sequenced before the genuine ones.
#[tokio::test]
async fn a_false_state_sequenced_before_the_genuine_one_is_not_adopted() {
    use rtk_types::Generation;
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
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
    let c = t.admit_without_asking(15003, &[]).await;
    t.catch_up_and_confirm().await;
    t.settled().await;
    // A, the committer, and B hear nothing from here on, so neither has answered the
    // newcomer's request when it is made.
    t.gate.hold();
    t.gate_b.hold();
    fixture::ask(&c.member).await;
    let request = requested(&t, c.member.device).await;
    // A vouches for no call and a policy that was never set, before anyone's genuine word.
    let everyone = [t.a.principal, t.b.principal, c.member.principal].into();
    let vote = false_vote(c.member.device, request, None, 9);
    t.send_control_to(&t.a, SYNC, vote, everyone).await;
    sequenced_after(&t, t.a.device, request, 1).await;
    // Now both hear the request: B answers genuinely, and A does too, after its false word.
    t.gate.release();
    t.gate_b.release();
    sequenced_after(&t, t.a.device, request, 2).await;
    sequenced_after(&t, t.b.device, request, 1).await;
    all_caught_up(&t, &[&c]).await;
    // A's false state and B's genuine one disagree (and A's later, genuine word does not
    // replace its first), so the newcomer holds nothing, and what the members hold has not
    // moved.
    assert!(!c.member.endpoint.call_synchronized(t.space).await.unwrap());
    let a = t.a.endpoint.call_speaking_policy(t.space).await.unwrap();
    assert_eq!(
        (a.mode, a.generation),
        (SpeakingMode::Visible, Generation(1))
    );
    agree(&[&t.a.endpoint, &t.b.endpoint], message).await;
    // It asks again, when it may, and this time A's first word is its genuine one.
    clock.advance(seconds(61));
    assert_eq!(fixture::ask(&c.member).await.len(), 1);
    t.synchronized(&c).await;
    all_agree(&t, &c, message).await;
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
    c.close().await;
    t.close().await;
}

/// Both existing members vouch first, in their own words, for `make`'s state, before either has
/// heard the newcomer's request (so neither has answered it genuinely yet).
async fn two_vouch_first_for(
    make: impl Fn(&Team, &fixture::Guest, u64, rtk_types::MessageRef) -> ForgedCall,
) -> (Team, fixture::Guest) {
    let t = Team::new().await;
    let message = t.start().await;
    let c = t.admit_without_asking(15003, &[]).await;
    t.catch_up_and_confirm().await;
    t.settled().await;
    // Neither member hears anything from here on.
    t.gate.hold();
    t.gate_b.hold();
    fixture::ask(&c.member).await;
    let request = requested(&t, c.member.device).await;
    let epoch =
        t.a.endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .epoch();
    let everyone: std::collections::BTreeSet<_> =
        [t.a.principal, t.b.principal, c.member.principal].into();
    for member in [&t.a, &t.b] {
        let vote = false_vote(
            c.member.device,
            request,
            Some(make(&t, &c, epoch, message)),
            1,
        );
        t.send_control_to(member, SYNC, vote, everyone.clone())
            .await;
        sequenced_after(&t, member.device, request, 1).await;
    }
    t.gate.release();
    t.gate_b.release();
    // Both answer the request genuinely as well, once they hear it.
    sequenced_after(&t, t.a.device, request, 2).await;
    sequenced_after(&t, t.b.device, request, 2).await;
    all_caught_up(&t, &[&c]).await;
    (t, c)
}
/// Two members who agree on a state that is not this group's still do not give it to a
/// newcomer: every receiver judges the state the same way.
async fn two_agree_on_a_state_that_is_not_the_groups(
    make: impl Fn(&Team, &fixture::Guest, u64, rtk_types::MessageRef) -> ForgedCall,
) {
    let (t, c) = two_vouch_first_for(make).await;
    assert!(!c.member.endpoint.call_synchronized(t.space).await.unwrap());
    assert!(c.member.endpoint.call_sessions().await.unwrap().is_empty());
    c.close().await;
    t.close().await;
}
/// The same two words, over this group, are the rule working as it says: agreement of two
/// principals on a state that describes the group is what gives a newcomer a state, whatever
/// the others hold (the limit that an anchor in the group would close).
#[tokio::test]
async fn two_members_who_agree_on_a_state_that_describes_the_group_give_it_to_the_newcomer() {
    let (t, c) = two_vouch_first_for(|t, c, epoch, message| {
        forged_call(
            t.space,
            epoch,
            &[t.a.device, t.b.device, c.member.device],
            message,
            t.thread,
        )
    })
    .await;
    assert!(c.member.endpoint.call_synchronized(t.space).await.unwrap());
    assert_eq!(c.member.endpoint.call_sessions().await.unwrap().len(), 1);
    c.close().await;
    t.close().await;
}
#[tokio::test]
async fn a_state_over_the_wrong_roster_is_not_adopted_even_when_two_members_agree() {
    two_agree_on_a_state_that_is_not_the_groups(|t, _, epoch, message| {
        forged_call(t.space, epoch, &[t.a.device, t.b.device], message, t.thread)
    })
    .await;
}
#[tokio::test]
async fn a_state_for_another_space_is_not_adopted_even_when_two_members_agree() {
    two_agree_on_a_state_that_is_not_the_groups(|t, c, epoch, message| {
        forged_call(
            rtk_types::SpaceId::from_bytes([9; 16]),
            epoch,
            &[t.a.device, t.b.device, c.member.device],
            message,
            t.thread,
        )
    })
    .await;
}
#[tokio::test]
async fn a_state_from_another_epoch_is_not_adopted_even_when_two_members_agree() {
    two_agree_on_a_state_that_is_not_the_groups(|t, c, epoch, message| {
        forged_call(
            t.space,
            epoch + 1,
            &[t.a.device, t.b.device, c.member.device],
            message,
            t.thread,
        )
    })
    .await;
}

/// Wait for the broker's log to stop growing, so that what the members have just sent is in it.
async fn quiet(t: &Team) -> rtk_types::Seq {
    loop {
        let before = t.tip().await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        if t.tip().await == before {
            return before;
        }
    }
}
/// `device` has sequenced `n` things after position `after`.
async fn sequenced_after(t: &Team, device: rtk_types::DeviceId, after: rtk_types::Seq, n: usize) {
    tokio::time::timeout(WAIT, async {
        loop {
            if t.sequenced_by(device)
                .await
                .iter()
                .filter(|seq| **seq > after)
                .count()
                >= n
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the member sent what it was expected to send");
}
/// Everything sent so far is sequenced, and the members and `guests` have applied all of it: what
/// a test asserts after this has had every chance to happen.
async fn all_caught_up(t: &Team, guests: &[&fixture::Guest]) {
    let tip = quiet(t).await;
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
/// A has applied everything sequenced so far (B may be deaf).
async fn a_has_applied_all(t: &Team) {
    let tip = quiet(t).await;
    eventually(&t.a.endpoint, || async {
        t.a.endpoint.space_info(t.space).await.unwrap().cursor >= tip
    })
    .await;
}
fn policy_change(generation: u64, mode: SpeakingMode) -> Vec<u8> {
    rtk_codec::to_vec(&CallCommand::SpeakingMode {
        generation: rtk_types::Generation(generation),
        mode,
    })
    .unwrap()
}
async fn policy_is(
    e: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    mode: SpeakingMode,
    generation: u64,
) {
    eventually(e, || async {
        let policy = e.call_speaking_policy(space).await.unwrap();
        (policy.mode, policy.generation) == (mode, rtk_types::Generation(generation))
    })
    .await;
}
/// After a recovery: the newcomer is in the ongoing call, and the next compare-and-set of the
/// policy applies to it, as it expects the generation the members hold.
async fn joins_and_follows_the_policy(
    t: &Team,
    c: &fixture::Guest,
    message: rtk_types::MessageRef,
    generation: u64,
    to: SpeakingMode,
) {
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
    t.command(
        &c.member,
        &c.client,
        t.join_command(&c.member, message).await,
    )
    .await;
    eventually(&t.a.endpoint, || async {
        t.a.endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&c.member.device)
    })
    .await;
    t.command(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation: rtk_types::Generation(generation),
            mode: to,
        },
    )
    .await;
    policy_is(&c.member.endpoint, t.space, to, generation + 1).await;
    all_agree(t, c, message).await;
}

#[tokio::test]
async fn a_request_inside_a_barrier_in_force_changes_nothing_for_anyone() {
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    t.start().await;
    // B hears nothing, so the newcomer's barrier stays open until it runs out.
    t.gate_b.hold();
    let c = t.admit_unconfirmed(15003, &[]).await;
    requested(&t, c.member.device).await;
    a_has_applied_all(&t).await;
    // C asks a second time while its first barrier is in force. The members void it and C
    // judges it by the same rule, so no new barrier opens...
    clock.advance(seconds(20));
    let id = t.send_control(&c.member, SYNC, request_body()).await;
    c.client.wait_accepted(id, WAIT).await.unwrap();
    a_has_applied_all(&t).await;
    // ...and the first one ends 30 s after the first request, not after the second.
    clock.advance(seconds(11));
    let id = t
        .send_control(&t.a, CONTROL, policy_change(0, SpeakingMode::Visible))
        .await;
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    policy_is(&t.a.endpoint, t.space, SpeakingMode::Visible, 1).await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_newcomer_whose_second_request_is_void_completes_on_the_votes_for_its_first() {
    let t = Team::new().await;
    t.start().await;
    let c = t.admit_unconfirmed(15003, &[]).await;
    requested(&t, c.member.device).await;
    a_has_applied_all(&t).await;
    // C asks a second time while its first barrier is in force: it judges that request void like
    // the members do, and keeps waiting for the votes for the first.
    let id = t.send_control(&c.member, SYNC, request_body()).await;
    c.client.wait_accepted(id, WAIT).await.unwrap();
    quiet(&t).await;
    t.catch_up_and_confirm().await;
    t.synchronized(&c).await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_vote_sequenced_after_the_barrier_counts_for_nothing() {
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    t.start().await;
    // B hears nothing, so the second of the two votes comes late.
    t.gate_b.hold();
    let c = t.admit_unconfirmed(15003, &[]).await;
    let request = requested(&t, c.member.device).await;
    a_has_applied_all(&t).await;
    clock.advance(seconds(31));
    t.gate_b.release();
    t.catch_up_and_confirm().await;
    sequenced_after(&t, t.b.device, request, 1).await;
    all_caught_up(&t, &[&c]).await;
    assert!(!c.member.endpoint.call_synchronized(t.space).await.unwrap());
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_synchronization_that_runs_out_of_positions_is_asked_for_again() {
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    t.command(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation: rtk_types::Generation(0),
            mode: SpeakingMode::Visible,
        },
    )
    .await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    // B hears nothing, so only one of the two members who must vouch for the newcomer can.
    t.gate_b.hold();
    let c = t.admit_unconfirmed(15003, &[]).await;
    let request = requested(&t, c.member.device).await;
    a_has_applied_all(&t).await;
    // The barrier covers 256 positions after the request. A fills all but the last with
    // controls that are void, and the last is void too...
    let junk = rtk_codec::to_vec(&CallCommand::Leave {
        announcement: message,
    })
    .unwrap();
    let mut last = None;
    for _ in quiet(&t).await.0..request.0 + 255 {
        last = Some(t.send_control(&t.a, CONTROL, junk.clone()).await);
    }
    if let Some(last) = last {
        t.ac.wait_accepted(last, WAIT).await.unwrap_err();
    }
    assert_eq!(t.tip().await.0, request.0 + 255);
    t.raw_control(&t.a, &t.ac, CONTROL, junk, Outcome::PolicyInputStale)
        .await;
    // ...but the next position is past it: a policy change applies at A, though the newcomer
    // still holds nothing.
    let id = t
        .send_control(&t.a, CONTROL, policy_change(1, SpeakingMode::Hidden))
        .await;
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    policy_is(&t.a.endpoint, t.space, SpeakingMode::Hidden, 2).await;
    assert!(!c.member.endpoint.call_synchronized(t.space).await.unwrap());
    // B hears again and its human confirms; the newcomer asks once more, when it may. What it
    // is given is the state of the members now, not the state at its admission.
    clock.advance(seconds(61));
    t.gate_b.release();
    t.catch_up_and_confirm().await;
    assert_eq!(fixture::ask(&c.member).await.len(), 1);
    t.synchronized(&c).await;
    policy_is(&c.member.endpoint, t.space, SpeakingMode::Hidden, 2).await;
    all_agree(&t, &c, message).await;
    joins_and_follows_the_policy(&t, &c, message, 2, SpeakingMode::Visible).await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_synchronization_that_runs_out_of_time_is_asked_for_again_when_it_may() {
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    t.command(
        &t.a,
        &t.ac,
        CallCommand::SpeakingMode {
            generation: rtk_types::Generation(0),
            mode: SpeakingMode::Visible,
        },
    )
    .await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    t.gate_b.hold();
    let c = t.admit_unconfirmed(15003, &[]).await;
    requested(&t, c.member.device).await;
    a_has_applied_all(&t).await;
    // While the barrier is live the device waits: it does not ask again after its retry time.
    clock.advance(seconds(11));
    assert!(fixture::ask(&c.member).await.is_empty());
    quiet(&t).await;
    assert_eq!(t.sequenced_by(c.member.device).await.len(), 1);
    // Past the barrier's time a policy change applies at A, though the newcomer holds nothing.
    clock.advance(seconds(20));
    let id = t
        .send_control(&t.a, CONTROL, policy_change(1, SpeakingMode::Hidden))
        .await;
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    policy_is(&t.a.endpoint, t.space, SpeakingMode::Hidden, 2).await;
    // The device asks again, but nobody may open a barrier so soon after one ran out: its
    // request is void, and calls are not held up by it.
    assert_eq!(fixture::ask(&c.member).await.len(), 1);
    quiet(&t).await;
    assert_eq!(t.sequenced_by(c.member.device).await.len(), 2);
    let id = t
        .send_control(&t.a, CONTROL, policy_change(2, SpeakingMode::Visible))
        .await;
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    policy_is(&t.a.endpoint, t.space, SpeakingMode::Visible, 3).await;
    assert!(!c.member.endpoint.call_synchronized(t.space).await.unwrap());
    // Later it may: B hears again, and the newcomer is given the state of the members now. (Its
    // void request left it believing a barrier of its own was open until 30 s after it.)
    clock.advance(seconds(31));
    t.gate_b.release();
    t.catch_up_and_confirm().await;
    assert_eq!(fixture::ask(&c.member).await.len(), 1);
    t.synchronized(&c).await;
    policy_is(&c.member.endpoint, t.space, SpeakingMode::Visible, 3).await;
    all_agree(&t, &c, message).await;
    joins_and_follows_the_policy(&t, &c, message, 3, SpeakingMode::Hidden).await;
    c.close().await;
    t.close().await;
}
#[tokio::test]
async fn a_barrier_covers_exactly_thirty_seconds_of_sequenced_time() {
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    let message = t.start().await;
    t.gate_b.hold();
    let c = t.admit_unconfirmed(15003, &[]).await;
    requested(&t, c.member.device).await;
    a_has_applied_all(&t).await;
    let junk = rtk_codec::to_vec(&CallCommand::Leave {
        announcement: message,
    })
    .unwrap();
    // Thirty seconds after the request is still inside the barrier...
    clock.advance(seconds(30));
    t.raw_control(&t.a, &t.ac, CONTROL, junk, Outcome::PolicyInputStale)
        .await;
    // ...and a moment later it is over: a policy change applies at A, newcomer or not.
    clock.advance(rtk_types::DurationMs::from_millis(1));
    let id = t
        .send_control(&t.a, CONTROL, policy_change(0, SpeakingMode::Visible))
        .await;
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    policy_is(&t.a.endpoint, t.space, SpeakingMode::Visible, 1).await;
    assert!(!c.member.endpoint.call_synchronized(t.space).await.unwrap());
    c.close().await;
    t.close().await;
}
#[tokio::test]
async fn a_membership_commit_ends_a_barrier() {
    let t = Team::new().await;
    let c = t.admit_unconfirmed(15003, &[]).await;
    requested(&t, c.member.device).await;
    a_has_applied_all(&t).await;
    // C's barrier is open: B has not vouched. A second device is admitted, and the commit ends
    // the barrier; if it did not, D's request would be void while C's barrier ran out.
    let d = t.admit(15004, &[&c]).await;
    assert!(d.member.endpoint.call_synchronized(t.space).await.unwrap());
    assert!(!c.member.endpoint.call_synchronized(t.space).await.unwrap());
    d.close().await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_join_right_revoked_while_a_synchronization_is_open_reaches_the_newcomer() {
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    // C asks. A answers at once; B's answer, the call as it stands at the request, waits for
    // B's human to confirm the larger audience.
    let c = t.admit_unconfirmed(15003, &[]).await;
    let request = requested(&t, c.member.device).await;
    sequenced_after(&t, t.a.device, request, 1).await;
    eventually(&t.b.endpoint, || async {
        t.b.endpoint.space_info(t.space).await.unwrap().cursor >= request
    })
    .await;
    // B loses `call:join` inside the barrier, and both members take B out of the call there.
    t.rights(t.b.principal, false, false).await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint] {
        let state = endpoint.call_session(message).await.unwrap();
        assert!(state.call.participants().is_empty());
    }
    // Now B's answer goes out. The two answers agree, but on the call before the revocation,
    // so they give the newcomer nothing.
    t.confirm_growth().await;
    sequenced_after(&t, t.b.device, request, 1).await;
    all_caught_up(&t, &[&c]).await;
    assert!(!c.member.endpoint.call_synchronized(t.space).await.unwrap());
    // Asked again when it may, the members answer with the call as they hold it now.
    clock.advance(seconds(11));
    assert_eq!(fixture::ask(&c.member).await.len(), 1);
    t.synchronized(&c).await;
    all_agree(&t, &c, message).await;
    let call = c.member.endpoint.call_session(message).await.unwrap().call;
    assert!(call.participants().is_empty());
    c.close().await;
    t.close().await;
}

/// C is waiting, its barrier ended by the admission of D, and its human has not yet confirmed
/// D's arrival: what it queues stays with it.
async fn c_waits_after_d_is_admitted(t: &Team) -> (fixture::Guest, fixture::Guest) {
    let c = t.admit_unconfirmed(15003, &[]).await;
    requested(t, c.member.device).await;
    a_has_applied_all(t).await;
    let d = t.admit(15004, &[&c]).await;
    (c, d)
}
#[tokio::test]
async fn a_device_does_not_ask_again_before_its_retry_time() {
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    let (c, d) = c_waits_after_d_is_admitted(&t).await;
    // Its barrier is over and its last request was accepted, but it was only just made.
    assert!(fixture::ask(&c.member).await.is_empty());
    t.confirm_growth_of(&c.member).await;
    quiet(&t).await;
    assert_eq!(t.sequenced_by(c.member.device).await.len(), 1);
    d.close().await;
    c.close().await;
    t.close().await;
}
#[tokio::test]
async fn a_device_keeps_one_request_waiting_not_many() {
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    let (c, d) = c_waits_after_d_is_admitted(&t).await;
    // Its retry time has come, twice over, but what it queued the first time is still waiting
    // for its human to confirm D, and it does not queue another.
    clock.advance(seconds(11));
    assert_eq!(fixture::ask(&c.member).await.len(), 1);
    clock.advance(seconds(11));
    assert!(fixture::ask(&c.member).await.is_empty());
    t.confirm_growth_of(&c.member).await;
    quiet(&t).await;
    assert_eq!(t.sequenced_by(c.member.device).await.len(), 2);
    d.close().await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_space_that_cannot_be_asked_in_does_not_keep_the_others_from_being_asked() {
    let t = Team::new().await;
    let c = t.admit_without_asking(15003, &[]).await;
    // C is a member of a second space as well, where A alone can vouch for it.
    let other =
        t.a.endpoint
            .create_space(
                t.pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
    common::join(&t.pki, &t.a, &t.ac, &c.member, other).await;
    // C may no longer read in whichever of the two spaces it asks in first.
    let (first, second) = if t.space < other {
        (t.space, other)
    } else {
        (other, t.space)
    };
    let mut rights =
        t.a.endpoint
            .authority_view(first, c.member.principal)
            .await
            .unwrap()
            .rights;
    rights.remove(&rtk_policy::Right::new("read").unwrap());
    let id =
        t.a.endpoint
            .publish_authority(
                first,
                c.member.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    eventually(&c.member.endpoint, || async {
        c.member.endpoint.call_synchronized(first).await.is_err()
    })
    .await;
    // It still asks where it can.
    let queued = fixture::ask(&c.member).await;
    assert_eq!(queued.len(), 1);
    c.client.wait_accepted(queued[0], WAIT).await.unwrap();
    assert!(
        t._broker
            .log(second)
            .await
            .iter()
            .any(|d| d.header.statement.sender_device == c.member.device)
    );
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_late_vote_for_an_earlier_request_counts_for_nothing_in_the_next_barrier() {
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    t.start().await;
    // B hears nothing, so the newcomer's first barrier runs out with B's vote for it unsent.
    t.gate_b.hold();
    let c = t.admit_unconfirmed(15003, &[]).await;
    requested(&t, c.member.device).await;
    a_has_applied_all(&t).await;
    clock.advance(seconds(31));
    let id = t
        .send_control(&t.a, CONTROL, policy_change(0, SpeakingMode::Visible))
        .await;
    t.ac.wait_accepted(id, WAIT).await.unwrap();
    policy_is(&t.a.endpoint, t.space, SpeakingMode::Visible, 1).await;
    clock.advance(seconds(31));
    // B hears it all and has its vote for the first request ready, held until its human
    // confirms the larger audience. The newcomer asks again before that, and B applies the new
    // request too.
    t.gate_b.release();
    let epoch = t.a.endpoint.space_info(t.space).await.unwrap().epoch;
    eventually(&t.b.endpoint, || async {
        t.b.endpoint.space_info(t.space).await.unwrap().epoch == epoch
    })
    .await;
    assert_eq!(fixture::ask(&c.member).await.len(), 1);
    quiet(&t).await;
    t.settled().await;
    // B's human confirms: its vote for the first request (the state before the change) goes
    // out ahead of its vote for the second, and counts for nothing in the second barrier.
    t.confirm_growth().await;
    t.synchronized(&c).await;
    policy_is(&c.member.endpoint, t.space, SpeakingMode::Visible, 1).await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_member_who_left_before_the_request_is_not_waited_for() {
    let t = Team::new().await;
    t.start().await;
    let c = t.admit_without_asking(15003, &[]).await;
    t.catch_up_and_confirm().await;
    // B leaves before the newcomer asks: of the two who could have vouched for it, one is left.
    let removed =
        t.a.endpoint
            .remove_device(t.space, t.b.device)
            .await
            .unwrap();
    t.ac.wait_accepted(removed, WAIT).await.unwrap();
    fixture::ask(&c.member).await;
    eventually(&c.member.endpoint, || async {
        c.member.endpoint.call_synchronized(t.space).await.unwrap()
    })
    .await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_vote_when_no_barrier_is_open_is_void() {
    let t = Team::new().await;
    let c = t.admit_without_asking(15003, &[]).await;
    // Nobody has asked, so nobody can have been asked for a state.
    let vote = false_vote(c.member.device, rtk_types::Seq(1), None, 1);
    t.raw_control(&t.a, &t.ac, SYNC, vote, Outcome::PolicyDenied)
        .await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_device_that_was_removed_before_it_synchronized_is_no_longer_waited_for() {
    let t = Team::new().await;
    let c = t.admit_unconfirmed(15003, &[]).await;
    let removed =
        t.a.endpoint
            .remove_device(t.space, c.member.device)
            .await
            .unwrap();
    t.ac.wait_accepted(removed, WAIT).await.unwrap();
    // The next device is vouched for with a state that no longer lists the removed one.
    let d = t.admit(15004, &[]).await;
    assert!(d.member.endpoint.call_synchronized(t.space).await.unwrap());
    d.close().await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn only_principals_who_were_in_the_space_at_the_admission_can_vouch_for_a_device() {
    let clock = driven_clock();
    let t = Team::on(common::Pki::new(clock.clone())).await;
    t.start().await;
    let c = t.admit_unconfirmed(15003, &[]).await;
    // D is admitted after C; its own admission ends C's barrier, and it is vouched for by A and B.
    let d = t.admit(15004, &[&c]).await;
    assert!(!c.member.endpoint.call_synchronized(t.space).await.unwrap());
    // C's human confirms the larger audience, so that C can speak again.
    t.confirm_growth_of(&c.member).await;
    // C asks again while A hears nothing. B, who was there before C, vouches genuinely; A and D
    // vouch for the same false state. D was not in the space when C was admitted, so its word is
    // not counted, and two matching votes never come.
    t.gate.hold();
    clock.advance(seconds(11));
    assert_eq!(fixture::ask(&c.member).await.len(), 1);
    let request = tokio::time::timeout(WAIT, async {
        loop {
            if let Some(seq) = t.sequenced_by(c.member.device).await.get(1).copied() {
                return seq;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("C asked again");
    let everyone: std::collections::BTreeSet<_> = [
        t.a.principal,
        t.b.principal,
        c.member.principal,
        d.member.principal,
    ]
    .into();
    let vote = false_vote(c.member.device, request, None, 9);
    t.send_control_to(&t.a, SYNC, vote.clone(), everyone.clone())
        .await;
    t.send_control_to(&d.member, SYNC, vote, everyone).await;
    t.gate.release();
    quiet(&t).await;
    t.settled().await;
    assert!(!c.member.endpoint.call_synchronized(t.space).await.unwrap());
    d.close().await;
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
