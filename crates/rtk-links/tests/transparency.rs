mod common;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_kt::*;
use rtk_links::{discovery::*, linkbox};
use rtk_types::*;

fn witness(seed: u8) -> (WitnessRecord, TransparencySigningKey) {
    let name = format!("witness-{seed}");
    let key = TransparencySigningKey::from_seed(&name, NoteRole::Witness, &[seed; 32]).unwrap();
    let declaration =
        SigningKey::generate(&mut SeededRng::from_u64(seed.into()), KeyClass::Witness);
    let record = WitnessRecord {
        name: name.clone(),
        public_key: key.public_key(),
        declared_operator: name.clone(),
        declared_infrastructure: name.clone(),
        cosigning_endpoint: format!("https://{name}.example/witness"),
        independence: IndependenceStatement {
            controlling_entity: name.clone(),
            administrators: vec![name.clone()],
            hosting_account: name.clone(),
            state_backend: name.clone(),
            infrastructure: vec![name],
        },
        declaration_key: declaration.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration)
    .unwrap();
    (record, key)
}
#[test]
fn provenance_and_exact_handle_proofs_bind_the_fresh_home_kt_head() {
    let vrf = VrfKey::from_secret(&[7; 32]);
    let mut log = TransparencyLog::open(
        "org.example/kt/1",
        VrfKey::from_secret(&[7; 32]),
        MemoryStore::new(),
    )
    .unwrap();
    let cert = rtk_proto::DeviceCertificate {
        principal: creator(),
        device: device(),
        device_key: signer().verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: rtk_proto::Admitter::Device(device()),
        issued_at: NOW,
    };
    let mut entry = KtEntry {
        principal: creator(),
        devices: vec![cert.clone()],
        custodian_keys: vec![],
        credentials: vec![],
        controller_set: None,
        attributes: vec![],
    };
    log.append(LookupIdentifier::Principal(creator()), entry.clone(), NOW)
        .unwrap();
    entry.attributes.push(KtAttribute::Handle(HandleBinding {
        handle: "alice@org.example".into(),
        principal: creator(),
        status: HandleStatus::Active,
        kt_position: 2,
        forward_until: None,
    }));
    log.append(
        LookupIdentifier::Handle("alice@org.example".into()),
        entry,
        NOW,
    )
    .unwrap();
    let make_forward = |name: &str, duration| {
        rtk_proto::Signed::sign(
            HandleForward {
                handle: format!("{name}@org.example"),
                device: device(),
                successor: PrincipalId::from_bytes([77; 16]),
                org: "successor.example".into(),
                issued_at: NOW,
                until: NOW.saturating_add(duration),
            },
            &signer(),
        )
        .unwrap()
    };
    let forward = make_forward("old", DurationMs::from_mins(30));
    let excessive = make_forward("long", DurationMs::from_days(91));
    let disabled = make_forward("disabled", DurationMs::from_mins(30));
    for f in [&forward, &excessive, &disabled] {
        let mut retired = KtEntry {
            principal: creator(),
            devices: vec![cert.clone()],
            custodian_keys: vec![],
            credentials: vec![],
            controller_set: None,
            attributes: vec![],
        };
        retired.attributes.push(KtAttribute::Handle(HandleBinding {
            handle: f.statement.handle.clone(),
            principal: creator(),
            status: HandleStatus::Retired,
            kt_position: 3,
            forward_until: (!f.statement.handle.starts_with("disabled@"))
                .then_some(f.statement.until),
        }));
        log.append(
            LookupIdentifier::Handle(f.statement.handle.clone()),
            retired,
            NOW,
        )
        .unwrap();
    }
    let root_key = TransparencySigningKey::from_seed("home-log", NoteRole::Log, &[5; 32]).unwrap();
    let (a, ak) = witness(1);
    let (b, bk) = witness(2);
    let (host, _) = witness(3);
    let policy = WitnessPolicy::new(2, vec![a, b], host.independence).unwrap();
    let mut note = CheckpointNote::sign(log.head(), &root_key).unwrap();
    for key in [&ak, &bk] {
        let c = Cosignature::sign(key, &note, NOW).unwrap();
        note = note
            .with_signature(c.to_note_signature(&key.public_key()))
            .unwrap();
    }
    let freshness = evaluate_freshness(
        &note,
        None,
        &[],
        &policy,
        NOW,
        DurationMs::from_hours(1),
        "org.example/kt/1",
        &root_key.public_key(),
    )
    .unwrap();
    let LookupResult::Found(response) = log.lookup(LookupIdentifier::Principal(creator())).unwrap()
    else {
        panic!("principal exists")
    };
    linkbox::verify_online_creator(&cert, &freshness, &response, vrf.public_key(), NOW).unwrap();
    let fragment = rtk_links::urls::Fragment::generate(
        rtk_net::Origin::parse("https://broker.example").unwrap(),
    );
    let ciphertext = linkbox::seal(
        &fragment,
        None,
        linkbox::Provenance {
            link: id(55),
            creator: creator(),
            device: device(),
            created_at: NOW,
            source_label: ConfidentialityLabel::Sealed,
            level: LinkLevel::L1,
            view_kind: None,
            content_digest: [0; 32],
        },
        b"unknown creator snapshot",
        &signer(),
        &mut SeededRng::from_u64(55),
    )
    .unwrap();
    let pending = linkbox::decrypt(&ciphertext, &fragment, None).unwrap();
    let (hint, _) = pending.creator_hint();
    let LookupResult::Found(discovered) = log.lookup(LookupIdentifier::Principal(hint)).unwrap()
    else {
        panic!("creator lookup")
    };
    assert_eq!(
        pending
            .verify_online(&freshness, &discovered, vrf.public_key(), id(55), NOW)
            .unwrap()
            .content
            .as_slice(),
        b"unknown creator snapshot"
    );
    let mut forged = cert.clone();
    forged.device_key =
        SigningKey::generate(&mut SeededRng::from_u64(88), KeyClass::Device).verifying_key();
    assert!(
        linkbox::verify_online_creator(&forged, &freshness, &response, vrf.public_key(), NOW)
            .is_err()
    );
    assert!(
        linkbox::verify_online_creator(
            &cert,
            &freshness,
            &response,
            vrf.public_key(),
            NOW.saturating_add(DurationMs::from_days(1))
        )
        .is_err()
    );
    let org_key = SigningKey::generate(&mut SeededRng::from_u64(44), KeyClass::OrgRoot);
    let root = rtk_identity::OrgRoot::new(OrgId::from_bytes([1; 16]), org_key.verifying_key());
    let route = rtk_proto::Signed::sign(
        HomeKtBinding {
            org: "org.example".into(),
            org_id: root.org(),
            origin: "org.example/kt/1".into(),
            log_key: root_key.public_key(),
            vrf: vrf.public_key().to_bytes(),
            issued_at: NOW,
            expiry: NOW.saturating_add(DurationMs::from_days(1)),
        },
        &org_key,
    )
    .unwrap();
    let home = HomeKt::verify(route.clone(), &root, NOW).unwrap();
    for lead in [1, 60_000, 60_001] {
        let mut remote = route.statement.clone();
        remote.issued_at = NOW.saturating_add(DurationMs::from_millis(lead));
        remote.expiry = NOW.saturating_add(DurationMs::from_mins(2));
        let signed = rtk_proto::Signed::sign(remote.clone(), &org_key).unwrap();
        assert_eq!(
            HomeKt::verify(signed.clone(), &root, NOW).is_ok(),
            lead <= 60_000
        );
        assert!(HomeKt::verify(signed, &root, remote.expiry).is_err());
    }
    let mut empty_window = route.statement.clone();
    empty_window.issued_at = NOW.saturating_add(DurationMs::from_millis(1));
    empty_window.expiry = empty_window.issued_at;
    assert!(
        HomeKt::verify(
            rtk_proto::Signed::sign(empty_window, &org_key).unwrap(),
            &root,
            NOW
        )
        .is_err()
    );
    let mut wrong_org = route.statement.clone();
    wrong_org.org_id = OrgId::from_bytes([99; 16]);
    assert!(
        HomeKt::verify(
            rtk_proto::Signed::sign(wrong_org, &org_key).unwrap(),
            &root,
            NOW
        )
        .is_err()
    );
    let mut forged_route = route.clone();
    forged_route.statement.vrf = VrfKey::from_secret(&[99; 32]).public_key().to_bytes();
    assert!(HomeKt::verify(forged_route, &root, NOW).is_err());
    let mut forged_route = route.clone();
    forged_route.statement.origin = "other.example/kt/1".into();
    assert!(HomeKt::verify(forged_route, &root, NOW).is_err());
    let rates = RateDecision {
        caller: true,
        identity: true,
        org: true,
    };
    let wrong_kind = log
        .lookup(LookupIdentifier::Handle(disabled.statement.handle.clone()))
        .unwrap();
    assert_eq!(
        verify_handle_lookup(
            &disabled.statement.handle,
            &home,
            rates,
            &freshness,
            &wrong_kind,
            &note,
            Some(&disabled),
            NOW
        )
        .unwrap_err()
        .outcome(),
        Outcome::HandleRetired
    );
    let retired = log
        .lookup(LookupIdentifier::Handle("old@org.example".into()))
        .unwrap();
    for lead in [1, 60_000, 60_001] {
        let mut remote = forward.statement.clone();
        remote.issued_at = NOW.saturating_add(DurationMs::from_millis(lead));
        let signed = rtk_proto::Signed::sign(remote.clone(), &signer()).unwrap();
        assert_eq!(
            verify_handle_lookup(
                "old@org.example",
                &home,
                rates,
                &freshness,
                &retired,
                &note,
                Some(&signed),
                NOW
            )
            .is_ok(),
            lead <= 60_000
        );
        assert_eq!(
            verify_handle_lookup(
                "old@org.example",
                &home,
                rates,
                &freshness,
                &retired,
                &note,
                Some(&signed),
                remote.until
            )
            .unwrap_err()
            .outcome(),
            Outcome::HandleRetired
        );
    }
    let mut empty_window = forward.statement.clone();
    empty_window.issued_at = empty_window.until;
    assert!(
        verify_handle_lookup(
            "old@org.example",
            &home,
            rates,
            &freshness,
            &retired,
            &note,
            Some(&rtk_proto::Signed::sign(empty_window, &signer()).unwrap()),
            forward
                .statement
                .until
                .checked_sub(DurationMs::from_millis(1))
                .unwrap()
        )
        .is_err()
    );
    let resolved = verify_handle_lookup(
        "old@org.example",
        &home,
        rates,
        &freshness,
        &retired,
        &note,
        Some(&forward),
        NOW,
    )
    .unwrap();
    assert!(resolved.forwarded);
    assert_eq!(resolved.principal, forward.statement.successor);
    assert!(resolved.display.contains("successor.example"));
    assert_eq!(
        verify_handle_lookup(
            "old@org.example",
            &home,
            rates,
            &freshness,
            &retired,
            &note,
            None,
            NOW
        )
        .unwrap_err()
        .outcome(),
        Outcome::HandleRetired
    );
    assert_eq!(
        verify_handle_lookup(
            "old@org.example",
            &home,
            rates,
            &freshness,
            &retired,
            &note,
            Some(&forward),
            forward.statement.until
        )
        .unwrap_err()
        .outcome(),
        Outcome::HandleRetired
    );
    let long = log
        .lookup(LookupIdentifier::Handle("long@org.example".into()))
        .unwrap();
    assert_eq!(
        verify_handle_lookup(
            "long@org.example",
            &home,
            rates,
            &freshness,
            &long,
            &note,
            Some(&excessive),
            NOW
        )
        .unwrap_err()
        .outcome(),
        Outcome::HandleRetired
    );
    let mut tampered = forward.clone();
    tampered.statement.successor = creator();
    assert!(
        verify_handle_lookup(
            "old@org.example",
            &home,
            rates,
            &freshness,
            &retired,
            &note,
            Some(&tampered),
            NOW
        )
        .is_err()
    );
    let lookup = log
        .lookup(LookupIdentifier::Handle("alice@org.example".into()))
        .unwrap();
    assert_eq!(
        verify_handle_lookup(
            "ALICE@org.example",
            &home,
            rates,
            &freshness,
            &lookup,
            &note,
            None,
            NOW
        )
        .unwrap()
        .display,
        "alice@org.example"
    );
    assert!(
        verify_handle_lookup(
            "alice@other.example",
            &home,
            rates,
            &freshness,
            &lookup,
            &note,
            None,
            NOW
        )
        .is_err()
    );
    assert!(
        verify_handle_lookup(
            "ali@org.example",
            &home,
            rates,
            &freshness,
            &lookup,
            &note,
            None,
            NOW
        )
        .is_err()
    );
    let mut foreign_route = route.statement.clone();
    foreign_route.origin = "other.example/kt/1".into();
    let foreign = HomeKt::verify(
        rtk_proto::Signed::sign(foreign_route, &org_key).unwrap(),
        &root,
        NOW,
    )
    .unwrap();
    assert!(
        verify_handle_lookup(
            "alice@org.example",
            &foreign,
            rates,
            &freshness,
            &lookup,
            &note,
            None,
            NOW
        )
        .is_err()
    );
}
