//! A service that somebody operates is admitted for what it declares (PRD §3.4 path 4, §3.7,
//! §17.4): never into a host-confidential space when it runs on the host's side or says nothing.
mod common;
use common::{Member, WAIT};
use rtk_labels::inventory::{
    Destination, DestinationId, DestinationKind, EgressDeclaration, Placement,
};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, JoinDecision, JoinOffer, SpaceKind};
use rtk_types::{DurationMs, Generation, HasOutcome, KeyCustody, OperatingParty, Outcome, SpaceId};
use std::collections::BTreeSet;

fn party(name: &str) -> OperatingParty {
    name.parse().unwrap()
}

/// What a gateway of "Acme Gateways" on `infrastructure` declares before it knows anything about
/// the space it asks to join, its policy generation included.
fn declaration(gateway: &Member, space: SpaceId, infrastructure: &str) -> EgressDeclaration {
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: "gateway Acme Gateways".into(),
        kind: DestinationKind::Gateway,
        placement: Placement::Service {
            operator: Some(party("Acme Gateways")),
            infrastructure: Some(party(infrastructure)),
        },
    };
    destination.id = destination.expected_id().unwrap();
    EgressDeclaration {
        space,
        member: gateway.principal,
        device: gateway.device,
        policy_generation: Generation(0),
        issued_at: gateway.endpoint.now(),
        refresh_interval: DurationMs::from_days(1),
        destinations: vec![destination],
        persists_plaintext_to_disk: true,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: Vec::new(),
        unknown_paths: Vec::new(),
    }
}

/// The broker says who operates it and on whose infrastructure.
fn operator_statement(pki: &common::Pki) -> rtk_kt::SignedOperatorStatement {
    rtk_kt::sign_operator_statement(
        rtk_kt::OperatorStatement {
            operator: "Example Broker".into(),
            jurisdiction: "test jurisdiction".into(),
            independence: rtk_kt::IndependenceStatement {
                controlling_entity: "Example Broker".into(),
                hosting_account: "Example hosting account".into(),
                ..Default::default()
            },
            client_ip_retention: "none".into(),
            session_log_retention: "none".into(),
            audit_log_retention: "30 days".into(),
            delivery_record_retention: "30 days".into(),
            link_webhook_log_retention: "30 days".into(),
            join_request_retention: "30 days".into(),
            call_metadata_retention: "none".into(),
            roles: Default::default(),
            encryption_layer: None,
            at_rest_encryption: "encrypted disk".into(),
            backup_retention_ms: None,
            legal_demand_policy: "published".into(),
            transparency_report_cadence: "annual".into(),
            gateway_configs: vec![],
        },
        &pki.broker,
    )
    .unwrap()
}

async fn offer(host: &Member, gateway: &Member, space: SpaceId) -> rtk_sdk::Result<JoinOffer> {
    let invitation = host
        .endpoint
        .invite(space, gateway.principal)
        .await
        .unwrap();
    Ok(
        match gateway.endpoint.consider_invitation(invitation).await? {
            JoinDecision::Offer(offer) => *offer,
            JoinDecision::Held { .. } => common::accept_from_airlock(gateway, space).await,
            JoinDecision::Declined => panic!("the gateway's operator lets it join"),
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_confidential_space_admits_a_gateway_only_if_the_host_does_not_operate_it() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 12_501, PrincipalKind::Human).await;
    let gateway = Member::enroll_with_custody(
        &pki,
        12_502,
        PrincipalKind::Service,
        pki.feeds(1),
        KeyCustody::OperatedBy(party("Acme Gateways")),
    )
    .await;
    common::introduce(&alice, &gateway).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();

    // A gateway that declares nothing counts as the host's.
    assert_eq!(
        offer(&alice, &gateway, space).await.unwrap_err().outcome(),
        Outcome::NotAdmitted
    );

    // Nor is it enough to sign a declaration that names no service.
    let mut silent = declaration(&gateway, space, "Acme hosting account");
    silent.destinations.clear();
    gateway.endpoint.prepare_join_egress(silent).await.unwrap();
    assert_eq!(
        offer(&alice, &gateway, space).await.unwrap_err().outcome(),
        Outcome::NotAdmitted
    );

    // A space that may be read by its host admits it, and the label says what it counts as.
    let open = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Community), SpaceKind::Group)
        .await
        .unwrap();
    let joining = offer(&alice, &gateway, open).await.unwrap();
    let pending = alice.endpoint.admit(joining).await.unwrap();
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
    let label = alice.endpoint.space_info(open).await.unwrap().label_text;
    assert!(
        label.contains(&format!(
            "operator unknown, treated as host-operated service on device {}",
            gateway.device
        )),
        "{label}"
    );

    // The broker's operator statement names the infrastructure the gateway runs on. Only the
    // member that admits has read it: what the gateway knows cannot be relied on.
    alice
        .endpoint
        .record_broker_operator_statement(operator_statement(&pki), None, None)
        .await
        .unwrap();
    let hosted = declaration(&gateway, space, "Example hosting account");
    gateway.endpoint.prepare_join_egress(hosted).await.unwrap();
    let hosted = offer(&alice, &gateway, space).await.unwrap();
    assert_eq!(
        alice.endpoint.admit(hosted).await.unwrap_err().outcome(),
        Outcome::NotAdmitted
    );
    assert_eq!(alice.endpoint.space_info(space).await.unwrap().epoch, 0);

    // The same gateway on infrastructure of its own is admitted, with a declaration it signed
    // for the generation it learned from the invitation.
    let independent = declaration(&gateway, space, "Acme hosting account");
    gateway
        .endpoint
        .prepare_join_egress(independent)
        .await
        .unwrap();
    let offer = offer(&alice, &gateway, space).await.unwrap();
    let signed = &offer.egress.as_ref().unwrap().statement;
    assert_eq!(
        signed.policy_generation,
        alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation
    );
    let pending = alice.endpoint.admit(offer).await.unwrap();
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    gateway.endpoint.accept_welcome(welcome).await.unwrap();
    assert!(
        alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&gateway.principal)
    );

    // Who the host is follows from the policy and from what the broker signed. A member that
    // names the gateway's own parties as the host does not put it out.
    let own = BTreeSet::from([party("Acme Gateways"), party("Acme hosting account")]);
    let said = alice
        .endpoint
        .publish_gateway_inventory(space, Vec::new(), own)
        .await
        .unwrap();
    client.wait_accepted(said, WAIT).await.unwrap();
    let from = gateway.endpoint.space_info(space).await.unwrap().cursor;
    for delivery in broker.log(space).await {
        if delivery.annotation.statement.seq > from {
            gateway.endpoint.process_delivery(delivery).await.unwrap();
        }
    }
    let heard = gateway.endpoint.gateway_inventories(space).await.unwrap();
    assert!(
        heard
            .iter()
            .any(|inventory| inventory.host_parties.contains(&party("Acme Gateways")))
    );
    let must_leave = async |infrastructure: &str| {
        let placement = Placement::Service {
            operator: Some(party("Acme Gateways")),
            infrastructure: Some(party(infrastructure)),
        };
        gateway
            .endpoint
            .must_leave_for_placement(space, placement)
            .await
            .unwrap()
    };
    gateway
        .endpoint
        .record_broker_operator_statement(operator_statement(&pki), None, None)
        .await
        .unwrap();
    assert!(!must_leave("Acme hosting account").await);
    assert!(must_leave("Example hosting account").await);
    client.close().await;
}

/// A message may be copied into a space where a gateway or bridge reads along. Who runs that
/// service decides only whether the copy reaches the host, which the source space has to allow
/// (§3.5, §6.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_is_copied_into_a_space_with_a_gateway_unless_the_host_runs_it() {
    use rtk_policy::Right;
    use rtk_proto::{DerivativeValue, Payload, TextPayload};
    use rtk_sdk::{AuthorityRules, Compose, ExportSelection, ExternalSystem};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 12_541, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 12_542, PrincipalKind::Human).await;
    let gateway = Member::enroll_with_custody(
        &pki,
        12_543,
        PrincipalKind::Service,
        pki.feeds(1),
        KeyCustody::OperatedBy(party("Acme Gateways")),
    )
    .await;
    common::introduce(&alice, &bob).await;
    common::introduce(&alice, &gateway).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    for client in [&a, &b] {
        client.connected(WAIT).await.unwrap();
    }
    let source = bob
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &bob, &b, &alice, source).await;
    let destination = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    gateway
        .endpoint
        .prepare_join_egress(declaration(&gateway, destination, "Acme hosting account"))
        .await
        .unwrap();
    let pending = alice
        .endpoint
        .admit(offer(&alice, &gateway, destination).await.unwrap())
        .await
        .unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();

    let audience = BTreeSet::from([alice.principal, gateway.principal]);
    let heard = async |id| {
        let seq = b.wait_accepted(id, WAIT).await.unwrap();
        common::eventually(&alice.endpoint, || async {
            alice.endpoint.space_info(source).await.unwrap().cursor >= seq
        })
        .await;
    };
    let rules = AuthorityRules {
        rights: Some(
            ["read", "send", "declassify"]
                .into_iter()
                .map(|right| Right::new(right).unwrap())
                .collect(),
        ),
        export_grants: vec![rtk_sdk::ExportGrant {
            right: Right::new("declassify").unwrap(),
            source_thread: None,
            destination,
            audience: audience.clone(),
            issued_at: pki.now(),
            expiry: pki.now().saturating_add(DurationMs::from_mins(10)),
        }],
        ..Default::default()
    };
    let bobs = &bob.endpoint;
    heard(
        bobs.publish_authority(source, alice.principal, rules)
            .await
            .unwrap(),
    )
    .await;
    heard(
        bobs.publish_derivative_consent(source, DerivativeValue::Allow)
            .await
            .unwrap(),
    )
    .await;
    let mut message = Compose::new(
        source,
        bobs.space_info(source).await.unwrap().main_thread,
        Payload::Text(TextPayload {
            text: "for the other team too".into(),
            supersedes: None,
        }),
    );
    message.derivative_policy.cross_post = DerivativeValue::Allow;
    let message = bobs.send(message).await.unwrap();
    heard(message).await;
    let plan = ExportSelection {
        separate_export: false,
        sources: vec![bobs.sent_ref(message).await.unwrap()],
        destination,
        thread: alice
            .endpoint
            .space_info(destination)
            .await
            .unwrap()
            .main_thread,
        selection_rule: "the explicitly selected source".into(),
        audience,
        projection: false,
    };
    let copy = alice.endpoint.export_system(plan.clone()).await.unwrap();
    assert!(!copy.disclosure().unwrap().host_operated);

    // The gateway's operator turns out to be the host's own party: the copy would reach the host.
    let said = alice
        .endpoint
        .publish_gateway_inventory(destination, Vec::new(), [party("Acme Gateways")].into())
        .await
        .unwrap();
    a.wait_accepted(said, WAIT).await.unwrap();
    let refused = alice.endpoint.export_system(plan).await.err().unwrap();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    a.close().await;
    b.close().await;
}

/// A capability for a delegate covers the threads and the rights it was made for, and nobody but
/// this device can use it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegate_capability_is_scoped_to_its_threads() {
    use rtk_policy::{OperationRequest, Right};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 12_511, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    let endpoint = &alice.endpoint;
    let work = endpoint.create_thread(space, "work".into()).await.unwrap();
    let other = endpoint.create_thread(space, "other".into()).await.unwrap();
    let rights = || [Right::new("send").unwrap()].into();
    let expires = pki.now().saturating_add(DurationMs::from_mins(5));
    let capability = endpoint
        .delegate_capability(space, [work].into(), rights(), expires)
        .await
        .unwrap();
    for (threads, outcome) in [
        (Default::default(), Outcome::Malformed),
        (
            [rtk_types::ThreadId::from_bytes([7; 16])].into(),
            Outcome::NotFound,
        ),
    ] {
        assert_eq!(
            endpoint
                .delegate_capability(space, threads, rights(), expires)
                .await
                .unwrap_err()
                .outcome(),
            outcome
        );
    }
    let delegated = endpoint.delegate(rtk_sdk::DelegateContext::new(
        rtk_types::PrincipalId::from_bytes([9; 16]),
        rtk_policy::CapabilityToken::from_bytes(capability.0).unwrap(),
        endpoint.device_key(),
        true,
        rtk_types::RequestId::from_bytes([1; 16]),
    ));
    let send = |thread| OperationRequest {
        space: Some(space),
        thread: Some(thread),
        ..OperationRequest::new("send", Vec::new())
    };
    delegated.authorize(send(work)).await.unwrap();
    assert_eq!(
        delegated
            .authorize(send(other))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    client.close().await;
}

/// What an author decided about derivatives of their messages in a space (§12.9) is the default of
/// what they send there (§8.8), and stands although others count one publication for an hour
/// (§3.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authors_decision_about_derivatives_is_the_default_and_is_renewed() {
    renewal(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawal_stops_automatic_derivative_renewal() {
    renewal(true).await;
}

async fn renewal(withdraw: bool) {
    use rtk_proto::{DerivativePolicy, DerivativeValue};
    let start = rtk_env::Clock::now(&rtk_env::SystemClock).as_millis() - 3 * 60 * 60 * 1000;
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(
        rtk_types::Timestamp::from_millis(start),
    ));
    let pki = common::Pki::new(clock.clone());
    let alice = Member::enroll(&pki, 12_521, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    let endpoint = &alice.endpoint;
    let broker = pki.sqlite_broker();
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let standing = async || {
        endpoint
            .default_derivative_policy(space, None)
            .await
            .unwrap()
    };
    let renew = async || endpoint.renew_derivative_consent(&client).await.unwrap();
    assert_eq!(standing().await, DerivativePolicy::default());
    assert!(!renew().await, "nothing was decided");

    let published = endpoint
        .publish_derivative_consent(space, DerivativeValue::Allow)
        .await
        .unwrap();
    client.wait_accepted(published, WAIT).await.unwrap();
    let decided = standing().await;
    assert_eq!(decided.snapshot, DerivativeValue::Allow);
    assert!(
        decided.bridge_platforms.is_empty(),
        "a bridge is asked for by name"
    );
    assert!(!renew().await, "it was just published");
    for _ in 0..2 {
        clock.advance(DurationMs::from_mins(31));
        common::eventually(endpoint, || async { renew().await }).await;
        assert!(!renew().await);
        assert_eq!(standing().await, decided);
    }

    if withdraw {
        // The previous renewal must be applied: a pending decision would
        // independently prevent renewal, even with a usable manifest.
        let generation = async || {
            endpoint
                .consent_projections(space, [alice.principal].into())
                .await
                .unwrap()
                .fresh(
                    alice.principal,
                    space,
                    endpoint.now(),
                    DurationMs::from_days(1),
                )
                .map(|p| p.cg)
        };
        common::eventually(endpoint, || async { generation().await == Some(3) }).await;
        alice.withdraw_manifest(&pki).await;
        clock.advance(DurationMs::from_mins(31));
        assert!(!renew().await);
        assert_eq!(standing().await, DerivativePolicy::default());
        assert_eq!(generation().await, Some(3));
        client.close().await;
        return;
    }

    // Taken back, it is no default any more and nothing renews it.
    let published = endpoint
        .publish_derivative_consent(space, DerivativeValue::WithinSpace)
        .await
        .unwrap();
    client.wait_accepted(published, WAIT).await.unwrap();
    clock.advance(DurationMs::from_mins(31));
    assert_eq!(standing().await, DerivativePolicy::default());
    assert!(!renew().await);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawal_stops_a_queued_derivative_grant_on_reconnect() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 12_522, PrincipalKind::Human).await;
    let endpoint = &alice.endpoint;
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    let broker = pki.sqlite_broker();
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.close().await;
    let queued = endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    alice.withdraw_manifest(&pki).await;
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    assert_eq!(
        client
            .wait_accepted(queued, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityWithdrawn {
            id: "consent.manifest".parse().unwrap()
        }
    );
    client.close().await;
}

/// PRD §3.4 path 3 (b): endpoints refuse a device whose code the host serves, whoever invites it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_the_floor_and_a_later_earned_label_keep_host_served_devices_out() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 12_511, PrincipalKind::Human).await;
    let native = Member::enroll(&pki, 12_513, PrincipalKind::Human).await;
    common::introduce(&alice, &native).await;
    let serves = &pki.host_serves_code;
    serves.store(true, std::sync::atomic::Ordering::Relaxed);
    let browser = Member::enroll(&pki, 12_512, PrincipalKind::Human).await;
    common::introduce(&alice, &browser).await;
    assert_eq!(
        browser.facts.chain[0].certificate.statement.client_class,
        rtk_types::ClientClass::HostTrusting
    );
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let template = pki.template(SpaceTemplate::Team);
    assert_eq!(
        template.policy.min_label,
        rtk_types::ConfidentialityLabel::HostConfidential
    );
    let space = alice
        .endpoint
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    let offer = offer(&alice, &browser, space).await.unwrap();
    let admitted = alice.endpoint.admit(offer).await;
    assert_eq!(
        admitted.map(|_| ()).map_err(|error| error.outcome()),
        Err(Outcome::NotAdmitted)
    );
    // The signed minimum is only Sealed. Earn the stronger label after
    // the invitation, then check the live decision before the Add.
    let template = pki.unlisted();
    assert_eq!(
        template.policy.min_label,
        rtk_types::ConfidentialityLabel::Sealed
    );
    let other = alice
        .endpoint
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    let pending = self::offer(&alice, &browser, other).await.unwrap();
    alice
        .endpoint
        .verify_client_release(
            common::release::trust(),
            common::release::update(1, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    alice
        .endpoint
        .apply_kt_checkpoint(browser.facts.kt[0].checkpoint.clone(), Vec::new())
        .await
        .unwrap();
    let before = alice.endpoint.space_info(other).await.unwrap();
    assert_eq!(
        before.label,
        rtk_types::ConfidentialityLabel::HostConfidential
    );
    assert_eq!(
        alice
            .endpoint
            .admit(pending)
            .await
            .map(|_| ())
            .map_err(|error| error.outcome()),
        Err(Outcome::NotAdmitted)
    );
    let after = alice.endpoint.space_info(other).await.unwrap();
    assert_eq!(after.devices, before.devices);
    assert_eq!(after.epoch, before.epoch);
    assert_eq!(after.label, before.label);
    let native_offer = self::offer(&alice, &native, other).await.unwrap();
    alice.endpoint.admit(native_offer).await.unwrap();
    client.close().await;
}

/// PRD §3.4 path 3 (b): endpoints refuse a device whose code the host serves, whoever invites it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_confidential_space_refuses_a_device_whose_code_the_host_serves() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 12_511, PrincipalKind::Human).await;
    let native = Member::enroll(&pki, 12_513, PrincipalKind::Human).await;
    common::introduce(&alice, &native).await;
    let serves = &pki.host_serves_code;
    serves.store(true, std::sync::atomic::Ordering::Relaxed);
    let browser = Member::enroll(&pki, 12_512, PrincipalKind::Human).await;
    common::introduce(&alice, &browser).await;
    assert_eq!(
        native.facts.chain[0].certificate.statement.client_class,
        rtk_types::ClientClass::Native
    );
    assert_eq!(
        browser.facts.chain[0].certificate.statement.client_class,
        rtk_types::ClientClass::HostTrusting
    );
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    alice
        .endpoint
        .verify_client_release(
            common::release::trust(),
            common::release::update(1, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    alice
        .endpoint
        .apply_kt_checkpoint(browser.facts.kt[0].checkpoint.clone(), Vec::new())
        .await
        .unwrap();
    let template = pki.template(SpaceTemplate::Team);
    assert_eq!(
        template.policy.min_label,
        rtk_types::ConfidentialityLabel::HostConfidential
    );
    let space = alice
        .endpoint
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    // The requested floor and the label actually earned are distinct.
    let effective = alice.endpoint.space_info(space).await.unwrap().label;
    let control = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(control).await.unwrap().label,
        effective
    );
    let comparable = offer(&alice, &native, control).await.unwrap();
    alice.endpoint.admit(comparable).await.unwrap();
    assert_eq!(effective, rtk_types::ConfidentialityLabel::HostConfidential);
    let offer = offer(&alice, &browser, space).await.unwrap();
    let admitted = alice.endpoint.admit(offer).await;
    assert_eq!(
        admitted.map(|_| ()).map_err(|error| error.outcome()),
        Err(Outcome::NotAdmitted)
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archive_labels_name_only_the_operator_of_a_custodian() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 12_530, PrincipalKind::Human).await;
    let gateway = Member::enroll_with_custody(
        &pki,
        12_531,
        PrincipalKind::Service,
        pki.feeds(1),
        KeyCustody::OperatedBy(party("Acme Gateways")),
    )
    .await;
    common::introduce(&owner, &gateway).await;
    let sdk = &owner.endpoint;
    let client = BrokerClient::start(sdk.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    for custodian in [owner.principal, gateway.principal] {
        let space = sdk
            .create_named_space(
                pki.template(SpaceTemplate::Team),
                SpaceKind::Group,
                rtk_sdk::space_management::CreationOptions {
                    name: "Archive".into(),
                    policy: None,
                    confidentiality: rtk_types::Confidentiality::Sealed,
                    discoverability: rtk_types::Discoverability::Private,
                    retention: None,
                    default_burn: None,
                    group: rtk_mls::GroupPolicy {
                        history: rtk_mls::HistoryPolicy::Archive {
                            custodians: [custodian].into(),
                            retention: DurationMs::from_days(7),
                        },
                        ..Default::default()
                    },
                    witness_k: None,
                    kt_max_staleness: None,
                    verified_within: None,
                },
            )
            .await
            .unwrap();
        gateway
            .endpoint
            .prepare_join_egress(declaration(&gateway, space, "Acme hosting account"))
            .await
            .unwrap();
        let pending = sdk
            .admit(offer(&owner, &gateway, space).await.unwrap())
            .await
            .unwrap();
        client.wait_accepted(pending.commit, WAIT).await.unwrap();
        gateway
            .endpoint
            .accept_welcome(sdk.welcome(pending).await.unwrap())
            .await
            .unwrap();
        let notice = "Acme Gateways can read archived content.";
        for endpoint in [sdk, &gateway.endpoint] {
            let view = endpoint.space_info(space).await.unwrap();
            assert_eq!(
                view.label_text.contains(notice),
                custodian == gateway.principal
            );
        }
        let said = sdk
            .publish_gateway_inventory(space, Vec::new(), [party("Acme Gateways")].into())
            .await
            .unwrap();
        client.wait_accepted(said, WAIT).await.unwrap();
        let inventory = sdk.space_inventories(space).await.unwrap();
        assert_eq!(
            inventory
                .combinations
                .reductions
                .iter()
                .any(|rule| rule.id.as_str() == "LR-03"),
            custodian == gateway.principal
        );
    }
    client.close().await;
}
