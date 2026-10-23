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

#[tokio::test]
async fn a_device_admitted_during_a_call_enters_the_call_roster_at_the_commit() {
    use rtk_proto::PrincipalKind;
    let t = Team::new().await;
    let message = t.start().await;
    let before = t.a.endpoint.call_session(message).await.unwrap().call;
    let c = common::Member::enroll(&t.pki, 15003, PrincipalKind::Human).await;
    common::introduce(&t.a, &c).await;
    common::introduce(&t.b, &c).await;
    let client = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    client.connected(WAIT).await.unwrap();
    common::join(&t.pki, &t.a, &t.ac, &c, t.space).await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint] {
        eventually(endpoint, || async {
            endpoint
                .call_session(message)
                .await
                .unwrap()
                .call
                .roster()
                .contains(&c.device)
        })
        .await;
        let call = endpoint.call_session(message).await.unwrap().call;
        assert!(call.epoch() > before.epoch());
    }
    // History does not reach back past the admission, so the newcomer holds no call.
    assert!(c.endpoint.call_session(message).await.is_err());
    client.stop().await.unwrap();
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
