//! §§4.6, 7.1 and 21.2. Competing MLS commits, retry after epoch change and fresh-leaf readmission.
use super::*;
use rtk_mls::{
    DeviceSigner, Group, GroupPolicy, MemoryKv, Processed, Provider, RustCrypto, Validation,
};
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
) -> Result<(), Error> {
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
    let a = cert(1, &alice)?;
    let b = cert(2, &bob)?;
    let v = Validation {
        now,
        supported: &rtk_types::capabilities::all()
            .filter(|c| !c.is_withdrawn())
            .map(|c| c.capability_id())
            .collect(),
        profiles: &profiles(rng)?,
        verify_certificate: &|c| {
            if c == &a || c == &b {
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
    let policy = GroupPolicy::default();
    let group = Group::create(&pa, space(), &alice, &a, policy.clone(), &v)?;
    let ah = alice.sign_statement(template.clone())?;
    let bh = bob.sign_statement(PublicHeader {
        sender_device: b.device,
        ..template.clone()
    })?;
    let join = |pb: &Provider<'_, &MemoryKv>| -> Result<_, Error> {
        let package = rtk_mls::KeyPackage::generate(pb, &bob, &b, DurationMs::from_days(1), &v)?;
        let consent = bob.sign_statement(JoinConsent {
            space: space(),
            key_package_ref: package.reference(),
            inviter_principal: a.principal,
            expiry: now.saturating_add(DurationMs::from_hours(1)),
        })?;
        let proof =
            rtk_mls::VerifiedJoinConsent::verify(consent, &package, space(), a.principal, &v)?;
        let add = group.add_member(&pa, &alice, &ah, &proof, &v, |c| {
            if c == &b {
                Ok(())
            } else {
                Err(rtk_mls::Error::Credential)
            }
        })?;
        group.merge_pending(&pa, &alice, &[add.consent], &v, |_| Ok(()))?;
        Group::join(pb, &add.welcome, &proof, &policy, &v, |_| Ok(()))?;
        Ok(package.reference())
    };
    let old = MemoryKv::default();
    let pb = Provider::new(&crypto, &mut bob_rng, &old);
    let previous = join(&pb)?;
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
    drop(old);
    group.remove_member(&pa, &alice, &ah, b.device, &v)?;
    group.merge_pending(&pa, &alice, &[], &v, |_| Ok(()))?;
    let fresh = MemoryKv::default();
    let pb = Provider::new(&crypto, &mut bob_rng, &fresh);
    let replacement = join(&pb)?;
    let current = group.encrypt(&pa, &alice, &ah, b"after readmission", &v)?;
    let Processed::Application(received) = group.process(&pb, &current, &ah, &v)? else {
        return Err(Error::Malformed);
    };
    let rejoined = discarded
        && previous != replacement
        && group.epoch_authenticator(&pa)? == group.epoch_authenticator(&pb)?
        && received.plaintext.as_slice() == b"after readmission";
    for id in ["H-REST-3", "H-REST-5"] {
        results.entry(id).or_default().push(check(
            "old MLS state retired and a fresh leaf admitted with new keys",
            rejoined,
        ));
    }
    Ok(())
}
