mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::{JournalApplier, JournalStore, SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn monitor<P: JournalApplier, J: JournalStore>(p: Arc<P>, j: Arc<J>) {
    let mut f = Fixture::new();
    let a = f.open(p.clone(), j.clone()).await;
    let controller = SigningKey::generate(&mut f.rng, KeyClass::Controller);
    let external = SigningKey::generate(&mut f.rng, KeyClass::Controller);
    let material = KeyMaterial::ExternalEd25519(external.verifying_key());
    let id = material.id().unwrap();
    let plan = f.plan(2, PrincipalKind::Human);
    let principal = plan.principal;
    let ticket = a
        .issue_ticket(
            f.command(IssueTicket {
                admitting_device: None,
                plan: plan.clone(),
                mode: rtk_identity::EnrollmentMode::HumanFirstDevice,
                lifetime: DurationMs::from_hours(1),
            }),
            &mut f.rng,
        )
        .await
        .unwrap();
    let device = DeviceId::from_bytes([2; 16]);
    let dk = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let pop =
        rtk_identity::EnrollmentProof::sign(&ticket.ticket, &ticket.token, device, &dk).unwrap();
    let cert = Signed::sign(
        DeviceCertificate {
            device,
            principal,
            device_key: dk.verifying_key(),
            client_class: plan.client_class,
            key_custody: plan.key_custody,
            admitted_by: Admitter::Device(device),
            issued_at: f.clock.now(),
        },
        &dk,
    )
    .unwrap();
    let (submission, confirmation) =
        f.human_submission(&ticket.ticket, cert, &dk, Some(controller));
    let set = ControllerSet::new(
        0,
        f.controllers[&principal]
            .iter()
            .map(|k| KeyMaterial::Ed25519(k.verifying_key()))
            .collect(),
        1,
        2,
    )
    .unwrap();
    let controller = f.controllers[&principal][0].clone();
    let recovery_controller = f.controllers[&principal][1].clone();
    let enrolled = a
        .enroll_human(ticket.token, pop, submission, confirmation)
        .await
        .unwrap();
    let now = f.clock.now();
    let expiry = now.saturating_add(DurationMs::from_days(90));
    let attestation = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        material.clone(),
        now,
        expiry,
        &controller,
        &external,
        None,
    )
    .unwrap();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: material.clone(),
                validity_start: now,
                expiry,
                status_sources: vec![],
            }),
            signed_at: now,
        },
        &[&controller, &recovery_controller],
    )
    .unwrap();
    let (network, destination, listener, tls) = source().await;
    let body = b"published key status document";
    let fetch_clock = f.clock.clone();
    let sink = tokio::spawn(async move {
        respond(&listener, &tls, body, || {
            fetch_clock.advance(DurationMs::from_millis(160_000));
        })
        .await;
    });
    let registration = MonitorRegistration::new(
        principal,
        material,
        vec![StatusSource::PublishedDocument {
            url: format!("{}/status", destination.origin().as_str()),
        }],
    );
    let mut authorized = authorization.statement.clone();
    if let ControllerStatementBody::RoleBinding(body) = &mut authorized.body {
        body.status_sources = vec![format!("{}/status", destination.origin().as_str())];
    }
    let authorized =
        SignedControllerStatement::sign_ed25519(authorized, &[&controller, &recovery_controller])
            .unwrap();
    let mut binding = rtk_identity::ExternalRoleBinding::new_verified_ed25519(
        principal,
        BindingRole::Controller,
        attestation,
        &set,
        &[],
        &authorized,
        &external.verifying_key(),
        now,
        None,
        now,
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    let mut wrong_source = registration.clone();
    wrong_source.sources = vec![StatusSource::PublishedDocument {
        url: "https://unrelated.example/status".into(),
    }];
    assert_eq!(
        a.monitor_binding(
            f.command(wrong_source),
            binding.clone(),
            BindingAuthorization::Controllers(authorized.clone())
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
    a.monitor_binding(
        f.command(registration.clone()),
        binding.clone(),
        BindingAuthorization::Controllers(authorized.clone()),
    )
    .await
    .unwrap();
    let device_signature = dk
        .sign(
            rtk_identity::DEVICE_ROLE_BINDING_AUTHORIZATION,
            &authorized.statement,
        )
        .unwrap();
    let recovery_signature = f.recovery[&principal]
        .sign(&RecoveryRoleBindingAuthorization(
            authorized.statement.clone(),
        ))
        .unwrap();
    let mut dual = BindingAuthorization::DeviceAndRecovery {
        statement: authorized.statement.clone(),
        device,
        device_signature,
        recovery_signature: device_signature,
    };
    assert!(
        a.monitor_binding(
            f.command(registration.clone()),
            binding.clone(),
            dual.clone()
        )
        .await
        .is_err()
    );
    if let BindingAuthorization::DeviceAndRecovery {
        recovery_signature: signature,
        ..
    } = &mut dual
    {
        *signature = recovery_signature;
    }
    a.monitor_binding(f.command(registration), binding.clone(), dual)
        .await
        .unwrap();
    let current = a.principal(principal).await.unwrap().enrollment.credential;
    let signed = current.verify(&f.config.statement.authority.key).unwrap();
    assert_eq!(
        signed.external_roles,
        vec![rtk_proto::CredentialRole {
            key: id,
            role: BindingRole::Controller,
            valid_from: now,
            expires: expiry
        }]
    );
    let status = a.external_status(principal, id).await.unwrap();
    assert_eq!(status.label(), Some("external-status-stale"));
    assert_eq!(
        status.warning(),
        Some("An external revocation could be unseen.")
    );
    let fetch_start = f.clock.now();
    let watermark = a.poll_external_key(principal, id, &network).await.unwrap();
    watermark.verify(&f.config.statement.authority.key).unwrap();
    assert!(watermark.statement.advisory_only);
    assert_eq!(watermark.statement.polled_at, fetch_start);
    assert_eq!(watermark.statement.sources, vec![sha256(body)]);
    let endpoint_principal = rtk_identity::Principal::from_verified(
        &enrolled.credential,
        &f.config.statement.authority,
        &f.root,
        f.clock.now(),
        rtk_identity::DeviceSet::from_initial(
            enrolled.certificate.clone(),
            &dk.verifying_key(),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let update = &watermark.statement.binding_status;
    assert_eq!(update.statement.principal, principal);
    assert_eq!(update.statement.binding, binding.binding_id().unwrap());
    assert_eq!(
        update.statement.sources,
        vec![format!("{}/status", destination.origin().as_str())]
    );
    assert_eq!(update.statement.polled_at, fetch_start);
    binding
        .update_status(
            update,
            &endpoint_principal,
            &f.config.statement.authority,
            &f.root,
            f.clock.now(),
            f.clock.now(),
        )
        .unwrap();
    assert_eq!(binding.status_high_water(), Some(fetch_start));
    let listed = a.key_bindings(principal).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].binding.key.id().unwrap(), id);
    assert_eq!(listed[0].binding.role, BindingRole::Controller);
    assert_eq!(listed[0].binding.expiry, expiry);
    assert_eq!(listed[0].checked_at, Some(fetch_start));
    assert!(!listed[0].revoked);
    assert_eq!(
        binding
            .state(
                f.clock.now(),
                DurationMs::from_hours(24),
                f.clock.now(),
                f.clock.now(),
                DurationMs::from_hours(1)
            )
            .unwrap(),
        rtk_identity::BindingState::Live
    );

    tokio::time::timeout(std::time::Duration::from_secs(5), sink)
        .await
        .unwrap()
        .unwrap();
    // A second call before the due time uses the persisted successful poll, without dialing.
    assert_eq!(
        a.poll_external_key(principal, id, &network).await.unwrap(),
        watermark
    );
    drop(a);
    let a = f.open(p, j).await;
    assert_eq!(
        a.external_status(principal, id).await.unwrap().high_water,
        Some(watermark)
    );
    f.clock.set(
        fetch_start
            .saturating_add(DurationMs::from_hours(24))
            .saturating_add(DurationMs::from_millis(1)),
    );
    assert_eq!(
        binding
            .state(
                f.clock.now(),
                DurationMs::from_hours(24),
                f.clock.now(),
                f.clock.now(),
                DurationMs::from_hours(1)
            )
            .unwrap(),
        rtk_identity::BindingState::ExternalStatusStale
    );
    let status = a.external_status(principal, id).await.unwrap();
    assert_eq!(status.label(), Some("external-status-stale"));
    assert_eq!(
        status.warning(),
        Some("An external revocation could be unseen.")
    );
    assert!(a.poll_external_key(principal, id, &network).await.is_err());
    assert_eq!(
        a.external_status(principal, id)
            .await
            .unwrap()
            .high_water
            .unwrap()
            .statement
            .binding_status
            .statement
            .polled_at,
        fetch_start
    );
    assert!(a.external_status(principal, id).await.unwrap().stale);
    let request = BindingRevocation {
        revoke: Revoke {
            id: RevocationId::from_bytes([60; 16]),
            target: RevocationTarget::ExternalBinding { principal, key: id },
            compromised_since: None,
        },
        issued_at: f.clock.now(),
        expiry: f.clock.now().saturating_add(DurationMs::from_hours(1)),
    };
    let signatures: Vec<_> = [&controller, &recovery_controller]
        .iter()
        .map(|key| {
            (
                key.verifying_key(),
                key.sign(request.statement_class(), &request).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        a.revoke_binding_by_controllers(request.clone(), signatures[..1].to_vec())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut reserved = request.clone();
    reserved.revoke.id = RevocationId::from_bytes([0x80; 16]);
    let reserved_signatures = [&controller, &recovery_controller]
        .iter()
        .map(|key| {
            (
                key.verifying_key(),
                key.sign(reserved.statement_class(), &reserved).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        a.revoke_binding_by_controllers(reserved, reserved_signatures)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    a.revoke_binding_by_controllers(request.clone(), signatures)
        .await
        .unwrap();
    assert!(a.key_bindings(principal).await.unwrap()[0].revoked);
    assert!(
        a.principal(principal)
            .await
            .unwrap()
            .enrollment
            .credential
            .statement
            .external_roles
            .is_empty()
    );
    let mut request = DeviceBindingRevocation { device, request };
    request.request.revoke.id = RevocationId::from_bytes([61; 16]);
    let recovery = f.recovery[&principal]
        .sign(&RecoveryBindingRevocation(request.clone()))
        .unwrap();
    let signed = Signed::sign(request, &dk).unwrap();
    assert!(
        a.revoke_binding_by_device_and_recovery(signed.clone(), signed.signature)
            .await
            .is_err()
    );
    a.revoke_binding_by_device_and_recovery(signed, recovery)
        .await
        .unwrap();
    a.revoke(f.command(Revoke {
        id: RevocationId::from_bytes([7; 16]),
        target: RevocationTarget::ExternalBinding { principal, key: id },
        compromised_since: Some(now),
    }))
    .await
    .unwrap();
    let rtk_kt::LookupResult::Found(first) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap()
    else {
        panic!("missing binding")
    };
    assert!(
        first.entry.attributes.iter().any(|attribute| matches!(attribute, rtk_kt::KtAttribute::ExternalKeyRole(binding) if binding.role == "controller"))
    );
    f.clock.advance(DurationMs::from_millis(1));
    a.revoke(f.command(Revoke {
        id: RevocationId::from_bytes([8; 16]),
        target: RevocationTarget::ExternalBinding { principal, key: id },
        compromised_since: None,
    }))
    .await
    .unwrap();
    let rtk_kt::LookupResult::Found(second) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap()
    else {
        panic!("missing binding")
    };
    assert_eq!(
        first.entry.attributes, second.entry.attributes,
        "repeated revocation must preserve the earliest cutoff and suspect range"
    );
    assert_eq!(
        a.external_status(principal, id)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}
#[tokio::test]
async fn sqlite_poll_signed_high_water_staleness_and_revocation() {
    monitor(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await;
}
#[tokio::test]
async fn postgres_poll_signed_high_water_staleness_and_revocation() {
    let mut pg = rtk_testkit::PgCluster::start().await.unwrap();
    let db = pg.create_database().await;
    let tls = support::pg_tls::TlsPools::configure(&mut pg).await;
    let p = Arc::new(
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(pg.config(&db), 4))
            .await
            .unwrap(),
    );
    let j = Arc::new(
        rtk_store_pg::PostgresJournalStore::from_pool(tls.pool(pg.config(&db), 4), p.as_ref())
            .await
            .unwrap(),
    );
    monitor(p, j).await;
}
#[test]
fn polling_bound_and_clock_regression() {
    let now = Timestamp::from_millis(1000);
    assert!(poll_schedule(now, None, now, DurationMs::from_days(7)).is_ok());
    assert_eq!(
        poll_schedule(now, None, now, DurationMs::from_days(8))
            .unwrap_err()
            .outcome(),
        Outcome::BoundViolated {
            parameter: Param::ExternalKeyStatusPolling
        }
    );
    assert!(
        poll_schedule(
            now,
            Some(Timestamp::from_millis(1001)),
            now,
            DurationMs::from_hours(24)
        )
        .is_err()
    );
}

async fn source() -> (
    rtk_net::Network,
    rtk_net::Destination,
    tokio::net::TcpListener,
    tokio_rustls::TlsAcceptor,
) {
    let ca = rtk_testkit::TestCa::new();
    let cert = ca.issue_localhost();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = rtk_net::Destination::parse(&format!(
        "https://127.0.0.1:{}/status",
        listener.local_addr().unwrap().port()
    ))
    .unwrap();
    let mut policy = rtk_net::NetworkPolicy::default();
    policy
        .allowed_ports
        .insert((destination.protocol(), destination.port()));
    policy
        .internal_destinations
        .push(rtk_net::InternalDestination {
            origin: destination.origin().clone(),
            addresses: ["127.0.0.1".parse().unwrap()].into(),
        });
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![ca.cert_der()]),
        None,
        None,
        Arc::new(rtk_env::ManualClock::new(Timestamp::from_millis(
            1_791_000_000_000,
        ))),
    )
    .unwrap();
    let network = rtk_net::Network::new(policy, Arc::new(rtk_net::SystemDns::new().unwrap()), tls);
    (
        network,
        destination,
        listener,
        tokio_rustls::TlsAcceptor::from(Arc::new(cert.server_config())),
    )
}

async fn respond(
    listener: &tokio::net::TcpListener,
    tls: &tokio_rustls::TlsAcceptor,
    body: &[u8],
    on_request: impl FnOnce(),
) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut stream = tls.accept(socket).await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
        assert!(header.len() < 8192);
    }
    on_request();
    stream
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(body).await.unwrap();
    stream.shutdown().await.unwrap();
}

#[tokio::test]
async fn an_ssh_forge_removal_is_reported_without_revoking_the_binding() {
    // The existing reference SSH signature covers precisely this principal, interval and key.
    #[derive(serde::Serialize)]
    struct Claim {
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        direction: &'static str,
    }
    let start = Timestamp::from_millis(1);
    let expiry = Timestamp::from_millis(1000);
    let mut f = Fixture::at(start);
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    f.enroll(&a, 50, PrincipalKind::Human).await;
    let principal = PrincipalId::from_bytes([50; 16]);
    let line = include_str!("../../rtk-identity/tests/fixtures/ssh.pub").trim();
    let key = KeyMaterial::Ssh(line.into());
    let id = key.id().unwrap();
    let (network, destination, listener, tls) = source().await;
    let url = format!("{}/account.keys", destination.origin().as_str());
    let mut registration = MonitorRegistration::new(
        principal,
        key.clone(),
        vec![
            serde_json::from_value(serde_json::json!({"SshForge":{"url":url,"account":"account"}}))
                .unwrap(),
        ],
    );
    registration.polling = DurationMs::from_millis(10);
    let controllers = &f.controllers[&principal];
    let signed = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            signed_at: start,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: key.clone(),
                validity_start: start,
                expiry,
                status_sources: vec![url.clone()],
            }),
        },
        &[&controllers[0], &controllers[1]],
    )
    .unwrap();
    let controller_signature = controllers[0]
        .sign(
            StatementClass::new(
                "ratatoskr.identity.identity-attestation",
                KeyClass::Controller,
            ),
            &Claim {
                principal,
                key,
                validity_start: start,
                expiry,
                direction: "controller-to-external",
            },
        )
        .unwrap();
    a.register_monitor(
        f.command(registration),
        ExternalBindingEvidence {
            controller_signature: BindingSignature::Ed25519(controller_signature),
            external_signature: BindingSignature::Sshsig(
                include_str!("../../rtk-identity/tests/fixtures/ssh-attestation.sig").into(),
            ),
            authorization: BindingAuthorization::Controllers(signed),
            openpgp_certificate: None,
        },
    )
    .await
    .unwrap();
    let poll = async |body: &[u8]| {
        let (result, ()) = tokio::join!(
            a.poll_external_key(principal, id, &network),
            respond(&listener, &tls, body, || {})
        );
        result
    };
    let listing = format!("{} another-comment\n", line.rsplit_once(' ').unwrap().0);
    let first = poll(listing.as_bytes()).await.unwrap();
    f.clock.advance(DurationMs::from_millis(11));
    assert!(poll(b"<html>not a list</html>").await.is_err());
    assert_eq!(
        a.external_status(principal, id).await.unwrap().high_water,
        Some(first)
    );
    let removed = poll(b"").await.unwrap();
    removed.verify(&f.config.statement.authority.key).unwrap();
    let json = serde_json::to_value(&removed.statement).unwrap();
    let observation = &json["forges"][0];
    assert_eq!(observation["url"], url);
    assert_eq!(observation["account"], "account");
    assert_eq!(observation["listed"], false);
    assert_eq!(
        observation["removed_at"],
        serde_json::to_value(f.clock.now()).unwrap()
    );
    assert!(a.external_status(principal, id).await.is_ok());
}
