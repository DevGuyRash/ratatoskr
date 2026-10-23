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
    use rtk_proto::PrincipalKind;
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
    // The newcomer is admitted and reads its label before it hears anything from the space:
    // the label is hidden-speaking still.
    let c = common::Member::enroll(&t.pki, 15003, PrincipalKind::Human).await;
    common::introduce(&t.a, &c).await;
    common::introduce(&t.b, &c).await;
    let invitation = t.a.endpoint.invite(t.space, c.principal).await.unwrap();
    let offer = match c.endpoint.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&c, t.space).await,
        rtk_sdk::JoinDecision::Declined => panic!("the invitee's manifest allows the join"),
    };
    let pending = t.a.endpoint.admit(offer).await.unwrap();
    t.ac.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = t.a.endpoint.welcome(pending).await.unwrap();
    c.endpoint.accept_welcome(welcome).await.unwrap();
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
    assert!(!visible(&c.endpoint).await);
    // Then it hears the handoff, and its label follows the policy as the others' does.
    let client = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    client.connected(WAIT).await.unwrap();
    eventually(&c.endpoint, || visible(&c.endpoint)).await;
    assert!(visible(&t.a.endpoint).await);
    client.stop().await.unwrap();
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

/// The shape of a committer's handoff to the space, without a call. The control is internal to
/// the endpoint, so a test that forges one writes the same record by hand.
#[derive(serde::Serialize)]
struct Forged<T> {
    commit: rtk_types::Seq,
    call: Option<T>,
    policy: rtk_sdk::calls::SpeakingPolicy,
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
const HANDOFF: &str = "rtk-sdk.call-handoff/1";
fn forged(commit: rtk_types::Seq, generation: u64) -> Vec<u8> {
    rtk_codec::to_vec(&Forged::<u8> {
        commit,
        call: None,
        policy: rtk_sdk::calls::SpeakingPolicy {
            mode: SpeakingMode::Visible,
            generation: rtk_types::Generation(generation),
        },
    })
    .unwrap()
}

#[tokio::test]
async fn controls_between_an_admission_and_its_handoff_are_void_for_every_member() {
    use rtk_types::Generation;
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    let (c, commit, pending) = t.admission_in_flight().await;
    let cc = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    // The commit is sequenced and B has applied it, so B's window is open, and A's commit is
    // still pending. Both say so before a control is sent, instead of letting it be void.
    let join = t.join_command(&t.b, message).await;
    for (member, command) in [(&t.b, join.clone()), (&t.a, join.clone())] {
        assert_eq!(
            member
                .endpoint
                .call_command(t.space, t.thread, command)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyInputStale
        );
    }
    // Sent anyway, B's join is void, and so is B's own claim to hand over a state it has no
    // part in.
    t.raw(
        &t.b,
        &t.bc,
        t.join_command(&t.b, message).await,
        Outcome::PolicyInputStale,
    )
    .await;
    t.raw_control(
        &t.b,
        &t.bc,
        HANDOFF,
        forged(commit, 9),
        Outcome::PolicyDenied,
    )
    .await;
    t.finish_admission(&c, &cc, pending).await;
    // A handed over the state at the admission, which the void controls did not change.
    let members = [&t.a.endpoint, &t.b.endpoint, &c.endpoint];
    holds(&c.endpoint, message).await;
    agree(&members, message).await;
    for endpoint in members {
        let held = endpoint.call_session(message).await.unwrap();
        assert!(held.call.participants().is_empty() && held.offers.is_empty());
        let policy = endpoint.call_speaking_policy(t.space).await.unwrap();
        assert_eq!(
            (policy.mode, policy.generation),
            (SpeakingMode::Hidden, Generation(0))
        );
    }
    // The window is shut: the same join now applies for all three.
    t.command(&t.b, &t.bc, t.join_command(&t.b, message).await)
        .await;
    eventually(&c.endpoint, || async {
        c.endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&t.b.device)
    })
    .await;
    agree(&members, message).await;
    cc.stop().await.unwrap();
    t.close().await;
}

/// A start `owner` made in `space` at `epoch` over `roster`, as a handoff would carry it.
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

/// A handoff is not taken at face value: the newcomer refuses one that does not describe this
/// group (`make` builds it from the members' devices and the group's epoch), and goes on to
/// take the committer's real one.
async fn refused_handoff(
    make: impl FnOnce(&Team, &common::Member, u64, rtk_types::MessageRef) -> ForgedCall,
) {
    let t = Team::new().await;
    let message = t.start().await;
    let (c, commit, pending) = t.admission_in_flight().await;
    let epoch =
        t.b.endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .epoch();
    let body = rtk_codec::to_vec(&Forged {
        commit,
        call: Some(make(&t, &c, epoch, message)),
        policy: rtk_sdk::calls::SpeakingPolicy {
            mode: SpeakingMode::Visible,
            generation: rtk_types::Generation(4),
        },
    })
    .unwrap();
    // Queued behind the commit, so sequenced before the handoff the endpoint makes itself.
    // Addressed to the roster the commit made, as the endpoint's own will be.
    let everyone = [t.a.principal, t.b.principal, c.principal].into();
    t.send_control_to(&t.a, HANDOFF, body, everyone).await;
    let cc = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    t.finish_admission(&c, &cc, pending).await;
    // The newcomer took neither the call nor the policy of the handoff it refused, and the
    // committer's real handoff, which follows, serves it: it agrees with the others.
    holds(&c.endpoint, message).await;
    agree(&[&t.a.endpoint, &t.b.endpoint, &c.endpoint], message).await;
    let policy = c.endpoint.call_speaking_policy(t.space).await.unwrap();
    assert_eq!(policy.generation, rtk_types::Generation(0));
    cc.stop().await.unwrap();
    t.close().await;
}
#[tokio::test]
async fn a_newcomer_refuses_a_handoff_whose_roster_is_not_the_groups() {
    refused_handoff(|t, _, epoch, message| {
        // The group's epoch, over a roster that leaves the newcomer out.
        forged_call(t.space, epoch, &[t.a.device, t.b.device], message, t.thread)
    })
    .await;
}
#[tokio::test]
async fn a_newcomer_refuses_a_handoff_for_another_space() {
    refused_handoff(|t, c, epoch, message| {
        forged_call(
            rtk_types::SpaceId::from_bytes([9; 16]),
            epoch,
            &[t.a.device, t.b.device, c.device],
            message,
            t.thread,
        )
    })
    .await;
}

#[tokio::test]
async fn a_newcomer_refuses_a_handoff_from_a_later_epoch() {
    refused_handoff(|t, c, epoch, message| {
        forged_call(
            t.space,
            epoch + 1,
            &[t.a.device, t.b.device, c.device],
            message,
            t.thread,
        )
    })
    .await;
}

#[tokio::test]
async fn an_admission_inside_an_open_window_extends_it_for_both_newcomers() {
    use rtk_proto::PrincipalKind;
    let t = Team::new().await;
    let message = t.start().await;
    t.grant(t.b.principal, "invite").await;
    let (c, _, pending) = t.admission_in_flight().await;
    // A has not heard its commit accepted. B, which has applied it, admits a second device
    // and hands over the state at that commit.
    let d = common::Member::enroll(&t.pki, 15004, PrincipalKind::Human).await;
    for other in [&t.a, &t.b, &c] {
        common::introduce(other, &d).await;
    }
    let dc = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        d.endpoint.clone(),
        t._broker.connector(),
    ));
    dc.connected(WAIT).await.unwrap();
    common::join(&t.pki, &t.b, &t.bc, &d, t.space).await;
    let cc = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    t.finish_admission(&c, &cc, pending).await;
    // The later handoff served both of them; A's own, for the earlier commit, came too late.
    let members = [&t.a.endpoint, &t.b.endpoint, &c.endpoint, &d.endpoint];
    for endpoint in members {
        eventually(endpoint, || async {
            endpoint.call_session(message).await.is_ok()
        })
        .await;
    }
    agree(&members, message).await;
    dc.stop().await.unwrap();
    cc.stop().await.unwrap();
    t.close().await;
}

#[tokio::test]
async fn a_handoff_for_another_commit_or_another_audience_is_void() {
    let t = Team::new().await;
    let message = t.start().await;
    let (c, commit, pending) = t.admission_in_flight().await;
    // The committer's own earlier handoffs are no more good than anyone's: one for another
    // commit, and one addressed to itself alone. No member takes either.
    let everyone = [t.a.principal, t.b.principal, c.principal].into();
    let other = t
        .send_control_to(
            &t.a,
            HANDOFF,
            forged(rtk_types::Seq(commit.0 - 1), 9),
            everyone,
        )
        .await;
    let mut compose = rtk_sdk::Compose::new(
        t.space,
        t.thread,
        rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: HANDOFF.into(),
            body: forged(commit, 9),
        }),
    );
    compose.audience = rtk_proto::Audience::Principals([t.a.principal].into());
    let partial = t.a.endpoint.send(compose).await.unwrap();
    let cc = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    t.finish_admission(&c, &cc, pending).await;
    for refused in [other, partial] {
        assert_eq!(
            t.ac.wait_accepted(refused, WAIT)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
    }
    // The real handoff followed and the newcomer holds the policy everyone holds.
    let members = [&t.a.endpoint, &t.b.endpoint, &c.endpoint];
    holds(&c.endpoint, message).await;
    agree(&members, message).await;
    let policy = c.endpoint.call_speaking_policy(t.space).await.unwrap();
    assert_eq!(policy.generation, rtk_types::Generation(0));
    cc.stop().await.unwrap();
    t.close().await;
}

#[tokio::test]
async fn the_window_ends_at_its_last_position_even_if_no_handoff_comes() {
    let t = Team::new().await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    let (c, commit, pending) = t.admission_in_flight().await;
    let join = rtk_codec::to_vec(&t.join_command(&t.b, message).await).unwrap();
    let tip = || async {
        t._broker
            .log(t.space)
            .await
            .last()
            .unwrap()
            .annotation
            .statement
            .seq
            .0
    };
    // The window covers the 256 positions after the commit. B fills all but the last with
    // controls that are void, joins at that last position (void) and again at the first
    // position after it (applied), though no handoff has come.
    let junk = rtk_codec::to_vec(&CallCommand::Leave {
        announcement: message,
    })
    .unwrap();
    // Anything B sent while confirming the admission has been sequenced by now.
    let settled = loop {
        let before = tip().await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        if tip().await == before {
            break before;
        }
    };
    let mut last = None;
    for _ in settled..commit.0 + 255 {
        last = Some(t.send_control(&t.b, "rtk-sdk.call/1", junk.clone()).await);
    }
    if let Some(last) = last {
        t.bc.wait_accepted(last, WAIT).await.unwrap_err();
    }
    assert_eq!(tip().await, commit.0 + 255);
    t.raw_control(
        &t.b,
        &t.bc,
        "rtk-sdk.call/1",
        join.clone(),
        Outcome::PolicyInputStale,
    )
    .await;
    let id = t.send_control(&t.b, "rtk-sdk.call/1", join).await;
    t.bc.wait_accepted(id, WAIT).await.unwrap();
    let held = t.b.endpoint.call_session(message).await.unwrap();
    assert!(held.call.participants().contains_key(&t.b.device));
    // A, released, agrees; its late handoff comes after the window and is void.
    let cc = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    t.finish_admission(&c, &cc, pending).await;
    agree(&[&t.a.endpoint, &t.b.endpoint], message).await;
    assert!(c.endpoint.call_session(message).await.is_err());
    cc.stop().await.unwrap();
    t.close().await;
}

#[tokio::test]
async fn the_window_ends_after_its_time_even_if_no_handoff_comes() {
    use rtk_env::{Clock, ManualClock};
    let clock = std::sync::Arc::new(ManualClock::new(rtk_env::SystemClock.now()));
    let t = Team::on(common::Pki::new(clock.clone())).await;
    let message = t.start().await;
    t.rights(t.b.principal, false, true).await;
    let (c, _, pending) = t.admission_in_flight().await;
    let join = t.join_command(&t.b, message).await;
    let body = rtk_codec::to_vec(&join).unwrap();
    // Inside the window B's join is void; once the window's time has passed it applies.
    t.raw_control(
        &t.b,
        &t.bc,
        "rtk-sdk.call/1",
        body.clone(),
        Outcome::PolicyInputStale,
    )
    .await;
    clock.advance(rtk_types::DurationMs::from_millis(31_000));
    let id = t.send_control(&t.b, "rtk-sdk.call/1", body).await;
    t.bc.wait_accepted(id, WAIT).await.unwrap();
    assert!(
        t.b.endpoint
            .call_session(message)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&t.b.device)
    );
    let cc = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    t.finish_admission(&c, &cc, pending).await;
    agree(&[&t.a.endpoint, &t.b.endpoint], message).await;
    cc.stop().await.unwrap();
    t.close().await;
}

#[tokio::test]
async fn a_handoff_outside_an_admissions_window_changes_nothing() {
    use rtk_types::Generation;
    let t = Team::new().await;
    t.raw_control(
        &t.a,
        &t.ac,
        HANDOFF,
        forged(rtk_types::Seq(1), 7),
        Outcome::PolicyDenied,
    )
    .await;
    for endpoint in [&t.a.endpoint, &t.b.endpoint] {
        let policy = endpoint.call_speaking_policy(t.space).await.unwrap();
        assert_eq!(
            (policy.mode, policy.generation),
            (SpeakingMode::Hidden, Generation(0))
        );
    }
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
