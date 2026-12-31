use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, Proposal,
    rendered_digest,
};
use rtk_types::{
    ClientClass, ControllerSeparation, DeviceId, KeyCustody, PrincipalId, ProposalId, Timestamp,
};

#[test]
fn confirmations_bind_channel_rendered_proposal_and_signing_device() {
    let mut rng = SeededRng::from_u64(702);
    let principal = PrincipalId::from_bytes([20; 16]);
    let device = DeviceId::from_bytes([21; 16]);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let devices = DeviceSet::from_initial(
        Signed::sign(
            DeviceCertificate {
                principal,
                device,
                device_key: key.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(device),
                issued_at: Timestamp::from_millis(1),
            },
            &key,
        )
        .unwrap(),
        &key.verifying_key(),
        None,
    )
    .unwrap();
    for class in [
        CeremonyClass::DestinationGrowth,
        CeremonyClass::HumanApproval,
    ] {
        let proposal = Proposal {
            id: ProposalId::from_bytes([22; 16]),
            class,
            principal,
            decision: vec![1, 2, 3],
            created_at: Timestamp::from_millis(1),
            expiry: Timestamp::from_millis(100),
        };
        let confirmation = CeremonyConfirmation {
            proposal: proposal.id,
            class,
            decision: CeremonyDecision::Confirm,
            rendered: rendered_digest(&proposal, "Approve the typed decision").unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device,
            confirmed_at: Timestamp::from_millis(2),
        };
        // Who judges a touch needs the person's controllers and where their agents run.
        for (channel, expected) in [
            (
                CeremonyChannel::SeparateDevice,
                Ok(ControllerSeparation::Cc1),
            ),
            (
                CeremonyChannel::HardwareAuthenticator(Box::new(rtk_proto::Presence {
                    key: rtk_proto::ControllerKeyId::from_bytes([1; 32]),
                    signature: rtk_proto::ControllerSignature::WebAuthn {
                        authenticator_data: vec![1],
                        client_data_json: vec![1],
                        signature: vec![1],
                    },
                })),
                Err(IdentityError::SeparationRequired),
            ),
        ] {
            let signed = Signed::sign(
                CeremonyConfirmation {
                    channel,
                    ..confirmation.clone()
                },
                &key,
            )
            .unwrap();
            if class == CeremonyClass::DestinationGrowth {
                assert_eq!(
                    confirm_expansion(
                        PreSendDecision::Paused,
                        &proposal,
                        "Approve the typed decision",
                        Some(&signed),
                        Some(&devices)
                    ),
                    Ok(PreSendDecision::Send)
                );
            } else {
                assert_eq!(
                    require_human_separation(
                        Some(&signed),
                        Some(&devices),
                        &proposal,
                        "Approve the typed decision"
                    ),
                    expected
                );
            }
        }
        for alteration in 0..4 {
            let mut changed = confirmation.clone();
            match alteration {
                0 => changed.channel = CeremonyChannel::SharedShell,
                1 => changed.rendered = rendered_digest(&proposal, "Different decision").unwrap(),
                2 => changed.device = DeviceId::from_bytes([23; 16]),
                _ => changed.confirmed_at = proposal.expiry,
            }
            let signed = Signed::sign(changed, &key).unwrap();
            if class == CeremonyClass::DestinationGrowth {
                assert!(
                    confirm_expansion(
                        PreSendDecision::Paused,
                        &proposal,
                        "Approve the typed decision",
                        Some(&signed),
                        Some(&devices)
                    )
                    .is_err()
                );
            } else {
                assert!(
                    require_human_separation(
                        Some(&signed),
                        Some(&devices),
                        &proposal,
                        "Approve the typed decision"
                    )
                    .is_err()
                );
            }
        }
    }
}
