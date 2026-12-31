//! PRD §§15.3, 17.6. Disposable registration, consent and platform transport fixtures.
use rtk_bridges::{Platform, notice::*, outbound::*, platform::*, registration::*};
use rtk_types::*;
pub fn milestones() -> Milestones {
    let mut m = Milestones::default();
    for stage in [Stage::NotifyEgress, Stage::IngestMirror] {
        for platform in Platform::ORDER {
            m.record(Milestone {
                platform,
                stage,
                test_record: "test fixture: public-interface conformance".into(),
                at: Timestamp::from_millis(0),
            })
            .unwrap();
        }
    }
    m
}
pub fn config(
    id: u8,
    space: SpaceId,
    principal: PrincipalId,
    device: DeviceId,
    mode: Mode,
    now: Timestamp,
) -> Config {
    Config {
        id: RegistrationId::from_bytes([id; 16]),
        generation: Generation(1),
        space,
        registrant: principal,
        device,
        platform: Platform::Slack,
        mode,
        credential: Some(SecretHandleId::from_bytes([8; 16])),
        destination_name: "Team workspace".into(),
        namespace: "team".into(),
        target: "channel".into(),
        placement: rtk_labels::inventory::Placement::EndpointLocal,
        expires: now.saturating_add(DurationMs::from_hours(2)),
    }
}
pub fn checks(principal: PrincipalId, locked: bool) -> RegistrationChecks {
    RegistrationChecks {
        caller: principal,
        authority: Ok(()),
        space_policy: Ok(()),
        approval: Ok(()),
        approved_text: Some("Slack: this platform keeps what it receives.".into()),
        locked,
        private_repository: true,
    }
}
pub fn notify_mode() -> Mode {
    Mode::Notify {
        opt_ins: OptIns::default(),
        cadence: Cadence::Hourly,
        choice: DigestChoice::Summary,
    }
}
pub fn bridge_auth() -> rtk_delivery::BridgeAuthorization {
    rtk_delivery::BridgeAuthorization {
        attachment: Ok(()),
        approval: Ok(()),
        operator_declared: true,
        direct_space: false,
        secret: false,
        per_principal_burn: false,
        consent: Ok(()),
        burn: Ok(()),
        authority: Ok(()),
        network: Ok(()),
        relay_header_protection: true,
    }
}
pub fn locator() -> Locator {
    Locator::parse(rtk_links::locator::native(&rtk_proto::Locator {
        key_id: rtk_proto::LocatorKeyId([1; 16]),
        sealed: vec![2; 48],
    }))
    .unwrap()
}
pub fn slack_request(
    delivery: &Delivery,
    registration: &Registration,
) -> rtk_bridges::Result<PlatformRequest> {
    use rtk_custodian::adapter::platform::Request;
    let native = delivery.bound_request(registration, "team")?;
    let (path, body) = match Request::decode(&native.body).unwrap() {
        Request::Delete { target, post } => (
            "/api/chat.delete",
            serde_json::json!({"channel":target,"ts":post}),
        ),
        Request::Notify { target, notice } => (
            "/api/chat.postMessage",
            serde_json::json!({"channel":target,"text":std::str::from_utf8(&notice).unwrap()}),
        ),
        Request::Post {
            thread: None,
            target,
            text,
            files,
        } => {
            assert!(files.is_empty());
            (
                "/api/chat.postMessage",
                serde_json::json!({"channel":target,"text":text}),
            )
        }
        _ => panic!("Slack fixture accepts only chat deliveries"),
    };
    Ok(PlatformRequest {
        method: "POST".into(),
        path: path.into(),
        content_type: "application/json".into(),
        body: serde_json::to_vec(&body).unwrap(),
    })
}
