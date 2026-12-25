//! §§4.6, 7.1 and 21.2. Competing MLS commits, retry after epoch change and fresh-leaf readmission.
use super::*;
use crate::coverage::{PairServices, PairSession};
use rtk_labels::evidence::PairCoverage;
use rtk_mls::{DeviceSigner, Group, MemoryKv, Processed, Provider, RustCrypto, Validation};
use rtk_proto::{Admitter, DeviceCertificate, JoinConsent, PublicHeader};
use rtk_types::{ClientClass, KeyCustody};

pub(super) fn profiles(rng: &mut SeededRng) -> Result<rtk_mls::ApprovedProfiles, Error> {
    let release = SigningKey::generate(rng, KeyClass::ReleaseSigner);
    let record = rtk_mls::ProfileRegistry {
        generation: Generation(1),
        suites: vec![rtk_mls::SuiteApproval {
            suite: 1,
            published_specification: "RFC 9420".into(),
            independent_interop: "rehearsal fixture".into(),
            review_record: "simulated approval for rehearsal only".into(),
        }],
    };
    Ok(rtk_mls::ApprovedProfiles::verify(
        &[Signed::sign(record, &release)?],
        &[release.verifying_key()],
        1,
        None,
    )?)
}

pub(super) fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    template: &PublicHeader,
) -> Result<rtk_mls::GroupSnapshot, Error> {
    use rtk_labels::platform::{self, InstallType, Platform};
    for (os, arch) in super::platforms::targets() {
        let classes = platform::unconfined(os, InstallType::User);
        let recipient = rtk_secrets::custody::RecipientPath {
            mode: rtk_secrets::custody::CarryMode::S2Bound,
            agent: true,
            enforcement: classes.x.class,
            custody: rtk_secrets::custody::Custody {
                class: classes.sc.class,
                basis: rtk_secrets::custody::ClassBasis::Declared,
            },
            veiled: false,
            signed_same_host_ack: false,
            require_attested: false,
        };
        let evidence = rtk_secrets::custody::CapabilityEvidence {
            kind: rtk_types::SecretKind::Token,
            recognized_kind: None,
            policy_decrypts: false,
            policy_mints: false,
            destination_mints: false,
            issuer_scope_mints: false,
            creator_declares_minting: false,
            production: false,
        };
        let (dm, _) = exchange(results, rng, template, Exchange::Platform(arch))?;
        results.entry("H-RCH-4").or_default().push(check(
            &format!("{os:?} {arch} simulated user startup and direct exchange"),
            dm && refused(
                rtk_secrets::custody::check_recipient(&evidence, recipient),
                Outcome::UnsupportedForRecipient,
            ) && classes
                .row
                .is_some_and(|r| r.tier_one && r.sandbox_built == matches!(os, Platform::Linux))
                && classes.sc.class == rtk_types::CustodianClass::Sc3
                && classes.x.class == rtk_types::EnforcementClass::X1
                && classes.cc.class == rtk_types::ControllerSeparation::Cc3,
        ));
    }
    let local = platform::unconfined(Platform::Linux, InstallType::User);
    results.entry("H-RPL-10").or_default().push(check(
        "member declares controller separation: none",
        local.cc.label == "controller separation: none",
    ));
    let (_, joined) = exchange(results, rng, template, Exchange::Competing)?;
    Ok(joined)
}

enum Exchange<'a> {
    Competing,
    Platform(&'a str),
    Requirements(&'a PairCoverage, &'a PairServices<'a>),
}

pub(crate) fn exercise_pair(
    seed: u64,
    pair: &PairCoverage,
    services: &PairServices<'_>,
) -> Result<bool, Error> {
    let digest = rtk_crypto::sha256(&rtk_codec::to_vec(&(seed, pairs::axes(pair)))?);
    if pair.first.as_str() == "space.bridged-pair" && pair.second.as_str() == "space.direct" {
        // §6.11 forbids presenting a bridged pair as direct. Refuse before creating a group.
        let bridge = rtk_sdk::SpaceKind::BridgedPair {
            bridge: p(1),
            platform: "chat".into(),
            platform_user: "member".into(),
            linked_principal: None,
            counterpart: p(2),
        };
        let direct = rtk_sdk::SpaceKind::Direct { peer: p(2) };
        let (bridged, _) = bridge.initial_group(p(1), true)?;
        let (locked, _) = direct.initial_group(p(1), true)?;
        let facts = rtk_labels::combinations::ConfigFacts {
            bridge_pair_described_direct: true,
            ..Default::default()
        };
        return Ok(refused(
            direct.verify_membership(p(1), &bridged),
            Outcome::HeaderMismatch,
        ) && refused(
            bridge.verify_membership(p(1), &locked),
            Outcome::HeaderMismatch,
        ) && refused(
            rtk_labels::combinations::reject(&facts),
            Outcome::ProhibitedCombination {
                rule: "PC-28".parse().map_err(|_| Error::Malformed)?,
            },
        ));
    }
    let mut rng = SeededRng::from_seed(digest);
    let mut header = super::retention::request_header(&mut rng, Timestamp::UNIX_EPOCH)?;
    header.effect_class = Some(
        if pairs::axes(pair)
            .iter()
            .any(|(id, _)| id.as_str() == "journal.evidence")
        {
            EffectClass::E3
        } else {
            EffectClass::E1
        },
    );
    header.validate()?;
    let (passed, _) = exchange(
        &mut Results::new(),
        &mut rng,
        &header,
        Exchange::Requirements(pair, services),
    )?;
    Ok(passed)
}

fn exchange(
    results: &mut Results,
    rng: &mut SeededRng,
    template: &PublicHeader,
    mode: Exchange<'_>,
) -> Result<(bool, rtk_mls::GroupSnapshot), Error> {
    let alice = DeviceSigner::generate(rng)?;
    let bob = DeviceSigner::generate(rng)?;
    // OpenMLS validates native KeyPackage lifetimes against the host clock (§15.4).
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let cert = |n: u8, signer: &DeviceSigner| -> Result<_, Error> {
        Ok(DeviceCertificate {
            device: d(n),
            principal: p(n.into()),
            device_key: signer.verifying_key()?,
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(d(n)),
            issued_at: now,
        })
    };
    let replacement_signer = DeviceSigner::generate(rng)?;
    let a = cert(1, &alice)?;
    let mut b = cert(2, &bob)?;
    let supported = if let Exchange::Requirements(pair, _) = mode {
        b.client_class = pairs::client(pair)?;
        pairs::session(pair, &bob, rng, now)?
    } else {
        rtk_types::capabilities::all()
            .filter(|c| !c.is_withdrawn())
            .map(|c| c.capability_id())
            .collect()
    };
    let replacement_cert = DeviceCertificate {
        principal: b.principal,
        ..cert(3, &replacement_signer)?
    };
    let v = Validation {
        now,
        supported: &supported,
        profiles: &profiles(rng)?,
        verify_certificate: &|c| {
            if c == &a || c == &b || c == &replacement_cert {
                Ok(())
            } else {
                Err(rtk_mls::Error::Credential)
            }
        },
    };
    let crypto = RustCrypto::default();
    let db = MemoryKv::default();
    let mut bob_rng = SeededRng::from_u64(207);
    let pa = Provider::new(&crypto, rng, &db);
    let kind = match mode {
        Exchange::Requirements(pair, _)
            if pairs::axes(pair)
                .iter()
                .any(|(id, _)| id.as_str() == "space.bridged-pair") =>
        {
            rtk_sdk::SpaceKind::BridgedPair {
                bridge: a.principal,
                platform: "chat".into(),
                platform_user: "member".into(),
                linked_principal: None,
                counterpart: b.principal,
            }
        }
        Exchange::Requirements(pair, _)
            if !pairs::axes(pair)
                .iter()
                .any(|(id, _)| id.as_str() == "space.direct") =>
        {
            rtk_sdk::SpaceKind::Group
        }
        _ => rtk_sdk::SpaceKind::Direct { peer: b.principal },
    };
    let (mut policy, members) = kind.initial_group(a.principal, true)?;
    if let Exchange::Requirements(pair, _) = mode {
        policy
            .required
            .extend([pair.first.clone(), pair.second.clone()]);
    }
    kind.verify_membership(a.principal, &policy)?;
    if policy.is_transparent() && policy.membership != rtk_mls::MembershipLock::Unlocked {
        // A locked space is a sealed space (§6.11): there is no such group.
        let refusal = Group::create(&pa, space(), &alice, &a, policy.clone(), &v);
        let nothing = rtk_mls::GroupSnapshot {
            space: space(),
            epoch: 0,
            policy,
            members: Vec::new(),
            active: false,
        };
        return Ok((
            matches!(refusal, Err(rtk_mls::Error::MembershipLock)),
            nothing,
        ));
    }
    let group = Group::create(&pa, space(), &alice, &a, policy.clone(), &v)?;
    let ah = alice.sign_statement(template.clone())?;
    let bh = bob.sign_statement(PublicHeader {
        sender_device: b.device,
        ..template.clone()
    })?;
    let join = |pb: &Provider<'_, &MemoryKv>,
                bob: &DeviceSigner,
                b: &DeviceCertificate|
     -> Result<_, Error> {
        let package = rtk_mls::KeyPackage::generate(pb, bob, b, DurationMs::from_days(1), &v)?;
        let consent = bob.sign_statement(JoinConsent {
            space: space(),
            key_package_ref: package.reference(),
            inviter_principal: a.principal,
            expiry: now.saturating_add(DurationMs::from_hours(1)),
            redemption: None,
        })?;
        let proof =
            rtk_mls::VerifiedJoinConsent::verify(consent, &package, space(), a.principal, &v)?;
        let add = group.add_member(&pa, &alice, &ah, &proof, &v, |c| {
            if c == b {
                Ok(())
            } else {
                Err(rtk_mls::Error::Credential)
            }
        })?;
        group.merge_pending(&pa, &alice, &[add.consent], &v, |_| Ok(()))?;
        if let Exchange::Requirements(pair, _) = mode {
            for (id, _) in pairs::axes(pair) {
                let mut reduced = supported.clone();
                reduced.remove(id);
                let missing = Validation {
                    supported: &reduced,
                    ..v
                };
                if !refused(
                    Group::join(pb, &add.welcome, &proof, &policy, &missing, |_| Ok(())),
                    Outcome::UnsupportedRequirement { id: id.clone() },
                ) {
                    return Err(Error::Malformed);
                }
            }
        }
        Group::join(pb, &add.welcome, &proof, &policy, &v, |_| Ok(()))?;
        Ok(package.reference())
    };
    let old = MemoryKv::default();
    let pb = Provider::new(&crypto, &mut bob_rng, &old);
    let previous = join(&pb, &bob, &b)?;
    let joined = group.info(&pb, &v)?;
    if let Exchange::Requirements(pair, services) = mode {
        let mut passed = joined.policy == policy
            && joined.members.contains(&b)
            && group.epoch_authenticator(&pa)? == group.epoch_authenticator(&pb)?;
        for (id, _) in pairs::axes(pair) {
            let mut reduced = supported.clone();
            reduced.remove(id);
            let missing = Validation {
                supported: &reduced,
                ..v
            };
            passed &= refused(
                group.encrypt(&pb, &bob, &bh, b"absent", &missing),
                Outcome::UnsupportedRequirement { id: id.clone() },
            );
        }
        let request = rtk_codec::to_vec(&pairs::axes(pair))?;
        let wire = group.encrypt(&pa, &alice, &ah, &request, &v)?;
        let wire = if policy
            .required
            .iter()
            .any(|id| id.as_str() == "store.postgres.fenced")
        {
            pairs::persist(services, &request, wire)?
        } else {
            wire
        };
        let Processed::Application(incoming) = group.process(&pb, &wire, &ah, &v)? else {
            return Err(Error::Malformed);
        };
        let decisions = pairs::dispatch(&incoming.plaintext, &joined, now, &bob, services)?;
        pairs::services(
            services,
            PairSession {
                group: &group,
                snapshot: &joined,
                origin: &pa,
                destination: &pb,
                validation: &v,
                sender: a.device,
                receiver: b.device,
                request: &incoming.plaintext,
            },
        )?;
        let wire = group.encrypt(&pb, &bob, &bh, &rtk_codec::to_vec(&decisions)?, &v)?;
        let Processed::Application(reply) = group.process(&pa, &wire, &bh, &v)? else {
            return Err(Error::Malformed);
        };
        let received: Vec<Option<Outcome>> = rtk_codec::from_slice(&reply.plaintext)?;
        passed &= incoming.plaintext.as_slice() == request && received == pairs::expected(pair);
        return Ok((passed, joined));
    }
    if let Exchange::Platform(arch) = mode {
        let wire = group.encrypt(&pa, &alice, &ah, arch.as_bytes(), &v)?;
        let Processed::Application(incoming) = group.process(&pb, &wire, &ah, &v)? else {
            return Err(Error::Malformed);
        };
        let ack = group.encrypt(&pb, &bob, &bh, b"received", &v)?;
        let Processed::Application(reply) = group.process(&pa, &ack, &bh, &v)? else {
            return Err(Error::Malformed);
        };
        let stranger = DeviceCertificate {
            principal: p(3),
            ..replacement_cert.clone()
        };
        return Ok((
            members == [a.principal, b.principal]
                && policy.membership.check(&stranger).is_err()
                && incoming.plaintext.as_slice() == arch.as_bytes()
                && reply.plaintext.as_slice() == b"received",
            joined,
        ));
    }
    let text = b"waiting for the winning commit";
    let queued = group.encrypt(&pb, &bob, &bh, text, &v)?;
    let winner = group.self_update(&pa, &alice, &ah, &v)?;
    let loser = group.self_update(&pb, &bob, &bh, &v)?;
    let accept = |wire: &[u8], epoch| -> Result<(), Error> {
        let frame = rtk_broker::mls::read_envelope(wire).map_err(|_| Error::Malformed)?;
        rtk_broker::mls::check_epoch(frame.epoch, epoch)?;
        Ok(())
    };
    let first_epoch = group.info(&pa, &v)?.epoch;
    accept(&winner, first_epoch)?;
    group.merge_pending(&pa, &alice, &[], &v, |_| Ok(()))?;
    let next = group.info(&pa, &v)?.epoch;
    let checks = results.entry("H-FED-4").or_default();
    checks.push(check(
        "winning commit fences both competing commit and queued message",
        next == first_epoch + 1
            && refused(accept(&loser, next), Outcome::EpochStale)
            && refused(accept(&queued, next), Outcome::EpochStale),
    ));
    group.discard_pending(&pb)?;
    let Processed::Commit(commit) = group.process(&pb, &winner, &ah, &v)? else {
        return Err(Error::Malformed);
    };
    group.merge(&pb, *commit, &[], &v, |_| Ok(()))?;
    let resent = group.encrypt(&pb, &bob, &bh, text, &v)?;
    accept(&resent, next)?;
    let Processed::Application(received) = group.process(&pa, &resent, &bh, &v)? else {
        return Err(Error::Malformed);
    };
    checks.push(check(
        "epoch-stale re-send delivers the queued plaintext under the winning epoch",
        received.plaintext.as_slice() == text && received.aad == bh.aad()? && resent != queued,
    ));
    let reissued = group.self_update(&pb, &bob, &bh, &v)?;
    accept(&reissued, next)?;
    group.merge_pending(&pb, &bob, &[], &v, |_| Ok(()))?;
    let Processed::Commit(commit) = group.process(&pa, &reissued, &bh, &v)? else {
        return Err(Error::Malformed);
    };
    group.merge(&pa, *commit, &[], &v, |_| Ok(()))?;
    checks.push(check(
        "losing commit reproposed in order converges on one epoch",
        group.epoch_authenticator(&pa)? == group.epoch_authenticator(&pb)?,
    ));

    group.retire(&pb)?;
    let discarded = group.encrypt(&pb, &bob, &bh, text, &v).is_err();
    let retired = group.info(&pb, &v)?;
    let absent =
        !retired.active && retired.members.is_empty() && group.epoch_authenticator(&pb).is_err();
    group.remove_member(&pa, &alice, &ah, b.device, &v)?;
    group.merge_pending(&pa, &alice, &[], &v, |_| Ok(()))?;
    let fresh = MemoryKv::default();
    let mut fresh_rng = SeededRng::from_u64(208);
    let fresh_provider = Provider::new(&crypto, &mut fresh_rng, &fresh);
    let replacement = join(&fresh_provider, &replacement_signer, &replacement_cert)?;
    let current = group.encrypt(&pa, &alice, &ah, b"after readmission", &v)?;
    let Processed::Application(received) = group.process(&fresh_provider, &current, &ah, &v)?
    else {
        return Err(Error::Malformed);
    };
    let rejoined = previous != replacement
        && group.epoch_authenticator(&pa)? == group.epoch_authenticator(&fresh_provider)?
        && received.plaintext.as_slice() == b"after readmission";
    results.entry("H-REST-3").or_default().push(check(
        "retired state cannot read traffic for the fresh leaf",
        discarded && absent && group.process(&pb, &current, &ah, &v).is_err() && rejoined,
    ));
    results.entry("H-REST-5").or_default().push(check(
        "new enrollment admits a fresh leaf with a different device key",
        replacement_cert.device != b.device
            && replacement_cert.device_key != b.device_key
            && rejoined,
    ));
    Ok((rejoined, joined))
}
