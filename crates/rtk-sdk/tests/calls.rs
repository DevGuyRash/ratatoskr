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
    // The newcomer takes the policy with its admission, so its label shows visible speaking at
    // once, as the others' does.
    let c = t.admit_unconfirmed(15003, &[]).await;
    assert!(visible(&c.member.endpoint).await);
    t.catch_up_and_confirm().await;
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

/// What a member could say about the state, in the layout of the earlier protocol in which
/// newcomers took the state from members' votes. A newcomer now takes no member's word, so such
/// a control changes nothing; the probes below send it to show that.
#[derive(serde::Serialize)]
enum Forged {
    #[allow(dead_code)]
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
/// A newcomer's report of the state it took with its Welcome.
const HANDOFF: &str = "rtk-sdk.call-handoff/1";
#[derive(serde::Serialize)]
struct Held {
    commit: rtk_types::Seq,
    digest: [u8; 32],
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

/// The members agree on the call and on the policy, and `c` is one of them.
async fn all_agree(t: &Team, c: &fixture::Guest, message: rtk_types::MessageRef) {
    holds(&c.member.endpoint, message).await;
    agree(&[&t.a.endpoint, &t.b.endpoint, &c.member.endpoint], message).await;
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

#[tokio::test]
async fn a_join_right_revoked_after_an_admission_reaches_the_newcomer() {
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    let c = t.admit_unconfirmed(15003, &[]).await;
    holds(&c.member.endpoint, message).await;
    // B loses `call:join` right after the admission: every member, the newcomer included,
    // takes B out of the call at that position.
    t.rights(t.b.principal, false, false).await;
    t.catch_up_and_confirm().await;
    all_caught_up(&t, &[&c]).await;
    all_agree(&t, &c, message).await;
    let call = c.member.endpoint.call_session(message).await.unwrap().call;
    assert!(call.participants().is_empty());
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn a_newcomer_report_of_a_state_the_members_do_not_hold_contradicts_the_space() {
    let t = Team::new().await;
    t.start().await;
    let c = t.admit_unconfirmed(15003, &[]).await;
    t.catch_up_and_confirm().await;
    let commit = t
        ._broker
        .log(t.space)
        .await
        .iter()
        .rfind(|d| d.header.statement.op_class == rtk_types::OpClass::Membership)
        .unwrap()
        .annotation
        .statement
        .seq;
    // The newcomer's own report, the state the members hold, contradicts nothing.
    all_caught_up(&t, &[&c]).await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint] {
        assert_eq!(
            endpoint.space_info(t.space).await.unwrap().state,
            rtk_sdk::SpaceState::Active
        );
    }
    // A report of another state for the same admission is evidence that the newcomer was handed
    // a state the group does not hold.
    let body = rtk_codec::to_vec(&Held {
        commit,
        digest: [7; 32],
    })
    .unwrap();
    t.send_control(&c.member, HANDOFF, body).await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint] {
        eventually(endpoint, || async {
            endpoint.space_info(t.space).await.unwrap().state == rtk_sdk::SpaceState::Contradicted
        })
        .await;
    }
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

// ---- Round-3 conformance probes (R3-1, R3-2) ----

/// Every endpoint in `endpoints` has applied everything sequenced so far.
async fn caught_up(t: &Team, endpoints: &[&rtk_sdk::Endpoint]) {
    let tip = quiet(t).await;
    for endpoint in endpoints {
        eventually(endpoint, || async {
            endpoint.space_info(t.space).await.unwrap().cursor >= tip
        })
        .await;
    }
}
/// The newcomer and `holder` hold the same speaking policy.
async fn same_policy(
    holder: &rtk_sdk::Endpoint,
    newcomer: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
) {
    let held = holder.call_speaking_policy(space).await.unwrap();
    let taken = newcomer.call_speaking_policy(space).await.unwrap();
    assert_eq!(
        (taken.mode, taken.generation),
        (held.mode, held.generation),
        "the newcomer holds the policy the existing member holds"
    );
}

#[tokio::test]
async fn a_newcomer_takes_the_state_when_its_committer_is_absent_and_one_other_holder_remains() {
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    let c = t.admit_unconfirmed(15003, &[]).await;
    // A, which committed the Add, hears nothing from here on; B is the only other holder.
    t.gate.hold();
    t.catch_up_and_confirm().await;
    holds(&c.member.endpoint, message).await;
    agree(&[&t.b.endpoint, &c.member.endpoint], message).await;
    t.gate.release();
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn one_eligible_principal_sequencing_a_false_state_does_not_fork_the_newcomer() {
    let t = Team::new().await;
    let message = t.start().await;
    // B leaves: A is the only principal that could vouch for the newcomer.
    let removed =
        t.a.endpoint
            .remove_device(t.space, t.b.device)
            .await
            .unwrap();
    t.ac.wait_accepted(removed, WAIT).await.unwrap();
    let c = t.admit_unconfirmed(15003, &[]).await;
    // A hears nothing for now (once everything it sent is in), so its genuine word cannot come
    // first.
    caught_up(&t, &[&t.a.endpoint, &c.member.endpoint]).await;
    t.gate.hold();
    // A false state from A's device: no call, visible speaking at generation 9.
    let everyone = [t.a.principal, c.member.principal].into();
    let vote = false_vote(c.member.device, rtk_types::Seq(1), None, 9);
    let before = t.tip().await;
    t.send_control_to(&t.a, SYNC, vote, everyone).await;
    sequenced_after(&t, t.a.device, before, 1).await;
    t.gate.release();
    caught_up(&t, &[&t.a.endpoint, &c.member.endpoint]).await;
    same_policy(&t.a.endpoint, &c.member.endpoint, t.space).await;
    holds(&c.member.endpoint, message).await;
    agree(&[&t.a.endpoint, &c.member.endpoint], message).await;
    c.close().await;
    t.close().await;
}

#[tokio::test]
async fn two_colluding_principals_without_call_rights_do_not_fork_the_newcomer() {
    let t = Team::new().await;
    let d = t.admit(15004, &[]).await;
    let message = t.start().await;
    for endpoint in [&t.b.endpoint, &d.member.endpoint] {
        holds(endpoint, message).await;
    }
    let c = t.admit_unconfirmed(15003, &[&d]).await;
    t.catch_up_and_confirm().await;
    let epoch = t.a.endpoint.space_info(t.space).await.unwrap().epoch;
    eventually(&d.member.endpoint, || async {
        d.member.endpoint.space_info(t.space).await.unwrap().epoch == epoch
    })
    .await;
    t.confirm_growth_of(&d.member).await;
    // Nobody hears anything for now (once everything sent is in), so the two false words come
    // first.
    caught_up(
        &t,
        &[
            &t.a.endpoint,
            &t.b.endpoint,
            &d.member.endpoint,
            &c.member.endpoint,
        ],
    )
    .await;
    t.gate.hold();
    t.gate_b.hold();
    d.gate.hold();
    // B and D, neither holding call:start, call:join or space:admin, send the same invented
    // call: another ID, visible speaking.
    let everyone: std::collections::BTreeSet<_> = [
        t.a.principal,
        t.b.principal,
        d.member.principal,
        c.member.principal,
    ]
    .into();
    let roster: Vec<_> =
        t.a.endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .roster()
            .iter()
            .copied()
            .collect();
    let before = t.tip().await;
    for member in [&t.b, &d.member] {
        let mut call = forged_call(t.space, epoch, &roster, message, t.thread);
        call.call
            .set_speaking_mode(
                rtk_calls::machine::Authority {
                    device: roster[0],
                    start: true,
                    join: true,
                    administer: true,
                },
                SpeakingMode::Visible,
            )
            .unwrap();
        let vote = false_vote(c.member.device, rtk_types::Seq(1), Some(call), 9);
        t.send_control_to(member, SYNC, vote, everyone.clone())
            .await;
    }
    for member in [&t.b, &d.member] {
        sequenced_after(&t, member.device, before, 1).await;
    }
    t.gate.release();
    t.gate_b.release();
    d.gate.release();
    caught_up(
        &t,
        &[
            &t.a.endpoint,
            &t.b.endpoint,
            &d.member.endpoint,
            &c.member.endpoint,
        ],
    )
    .await;
    holds(&c.member.endpoint, message).await;
    same_policy(&t.a.endpoint, &c.member.endpoint, t.space).await;
    agree(&[&t.a.endpoint, &c.member.endpoint], message).await;
    d.close().await;
    c.close().await;
    t.close().await;
}
