use rtk_crypto::{Argon2Params, KeyClass, Passphrase, SeededRng, SigningKey};
use rtk_links::{
    linkbox::{self, Provenance},
    locator, pages,
    urls::*,
};
use rtk_net::Origin;
use rtk_proto::{Admitter, DeviceCertificate, LocatorKind, LocatorTarget};
use rtk_types::*;

fn fixture() -> (
    SeededRng,
    SigningKey,
    DeviceCertificate,
    Provenance,
    Fragment,
) {
    let mut rng = SeededRng::from_u64(5);
    let signer = SigningKey::generate(&mut rng, KeyClass::Device);
    let cert = DeviceCertificate {
        device: DeviceId::from_bytes([1; 16]),
        principal: PrincipalId::from_bytes([2; 16]),
        device_key: signer.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::Device(DeviceId::from_bytes([3; 16])),
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let provenance = Provenance {
        link: new_link_id(&mut rng),
        creator: cert.principal,
        device: cert.device,
        created_at: Timestamp::from_millis(10),
        source_label: ConfidentialityLabel::Sealed,
        level: LinkLevel::L1,
        view_kind: None,
        content_digest: [0; 32],
    };
    let fragment = Fragment::generate(Origin::parse("https://broker.example").unwrap());
    (rng, signer, cert, provenance, fragment)
}

#[test]
fn l1_l2_nested_age_and_signed_provenance() {
    let (mut rng, signer, cert, mut provenance, fragment) = fixture();
    let content = b"An immutable snapshot.";
    let pass = Passphrase::new("a passphrase supplied locally".to_owned());
    let params = Argon2Params {
        memory_kib: 65536,
        ..Argon2Params::DEFAULT
    };
    for level in [LinkLevel::L1, LinkLevel::L2] {
        provenance.level = level;
        let factor = (level == LinkLevel::L2).then_some((&pass, params));
        let boxed = linkbox::seal(
            &fragment,
            factor,
            provenance.clone(),
            content,
            &signer,
            &mut rng,
        )
        .unwrap();
        assert!(boxed.starts_with(b"age-encryption.org/v1\n"));
        let opened = linkbox::open(
            &boxed,
            &fragment,
            factor.map(|f| f.0),
            &cert,
            provenance.link,
        )
        .unwrap();
        assert_eq!(opened.content.as_slice(), content);
        assert_eq!(opened.provenance.statement.level, level);
        let foreign = Fragment::generate(fragment.origin().clone());
        assert!(
            linkbox::open(
                &boxed,
                &foreign,
                factor.map(|f| f.0),
                &cert,
                provenance.link
            )
            .is_err()
        );
        let mut bad_cert = cert.clone();
        bad_cert.device_key = SigningKey::generate(&mut rng, KeyClass::Device).verifying_key();
        assert!(
            linkbox::open(
                &boxed,
                &fragment,
                factor.map(|f| f.0),
                &bad_cert,
                provenance.link
            )
            .is_err()
        );
        let mut damaged = boxed.clone();
        let index = damaged.len() - 1;
        damaged[index] ^= 1;
        assert!(
            linkbox::open(
                &damaged,
                &fragment,
                factor.map(|f| f.0),
                &cert,
                provenance.link
            )
            .is_err()
        );
        assert!(
            linkbox::open(
                &boxed[..boxed.len() - 1],
                &fragment,
                factor.map(|f| f.0),
                &cert,
                provenance.link
            )
            .is_err()
        );
        if level == LinkLevel::L2 {
            assert!(linkbox::open(&boxed, &fragment, None, &cert, provenance.link).is_err());
            let wrong = Passphrase::new("wrong factor".into());
            assert!(
                linkbox::open(&boxed, &fragment, Some(&wrong), &cert, provenance.link).is_err()
            );
        }
    }
}

#[test]
fn passphrase_floor_and_hostile_cost_fail_before_stretching() {
    let (_, _, cert, provenance, fragment) = fixture();
    let identity: age::x25519::Identity = fragment.identity_text().parse().unwrap();
    let header = |m, t, p| {
        format!(
            "rtk-linkbox-pw/1 argon2id m={m} t={t} p={p} s={} ",
            "00".repeat(16)
        )
    };
    for (m, t, p) in [
        (63 * 1024, 3, 1),
        (65536, 2, 1),
        (4 * 1024 * 1024, 3, 1),
        (65536, 3, 0),
        (65536, 99999, 1),
    ] {
        let line = header(m, t, p);
        let refusal = linkbox::parse_passphrase_header(line.trim_end().as_bytes())
            .unwrap_err()
            .outcome();
        let hostile = age::encrypt(
            &identity.to_public(),
            format!("{}\ninvalid inner file", line.trim_end()).as_bytes(),
        )
        .unwrap();
        // The same cost refusal wins even before prompting for the missing factor or
        // parsing the deliberately invalid inner age file.
        assert_eq!(
            linkbox::open(&hostile, &fragment, None, &cert, provenance.link)
                .err()
                .unwrap()
                .outcome(),
            refusal
        );
    }
    assert!(linkbox::parse_passphrase_header(header(65536, 3, 1).trim_end().as_bytes()).is_ok());
}

#[test]
fn fragment_is_client_only_and_origin_pin_rejects_redirects() {
    let (_, _, _, p, f) = fixture();
    let public = PublicLinkUrl::new(f.origin().clone(), p.link).unwrap();
    let full = f.share(public.as_str()).unwrap();
    let opener = OpenUrl::parse(&full).unwrap();
    assert_eq!(opener.destination().url(), public.as_str());
    assert!(!opener.destination().url().contains('#'));
    opener.verify_final_origin().unwrap();
    let short = f.share("https://short.example/slug").unwrap();
    let mut opener = OpenUrl::parse(&short).unwrap();
    let evil = PublicLinkUrl::new(Origin::parse("https://evil.example").unwrap(), p.link).unwrap();
    assert!(opener.redirect(evil.as_str()).is_err());
    opener.redirect(public.as_str()).unwrap();
    assert_eq!(
        opener.fragment.identity_text().as_str(),
        f.identity_text().as_str()
    );
    assert!(PublicLinkUrl::parse(&format!("{}?credential=x", public.as_str())).is_err());
    assert!(PublicLinkUrl::parse(&full).is_err());
}

#[test]
fn every_public_hop_and_the_final_pin_require_https() {
    let (_, _, _, provenance, fragment) = fixture();
    let valid = PublicLinkUrl::new(fragment.origin().clone(), provenance.link).unwrap();
    let wrong = valid.as_str().replacen("https:", "wss:", 1);
    assert!(PublicLinkUrl::parse(&wrong).is_err());
    assert!(fragment.share(&wrong).is_err());
    assert!(OpenUrl::parse(&format!("{wrong}#{}", fragment.expose_fragment().as_str())).is_err());
    let pin = Origin::parse("wss://broker.example").unwrap();
    assert!(PublicLinkUrl::new(pin.clone(), provenance.link).is_err());
    let foreign = Fragment::generate(pin);
    assert!(foreign.share(valid.as_str()).is_err());
    assert!(Fragment::parse(&foreign.expose_fragment()).is_err());
}

#[test]
fn locators_open_both_earlier_formats_and_authenticate_the_key_id() {
    use rtk_crypto::{AeadKey, AeadNonce};
    use zeroize::Zeroizing;
    let id = locator::LocatorKeyId([0; 16]);
    let old = locator::LocatorKey::from_sealed_control(id, Zeroizing::new([8; 32]));
    let target = LocatorTarget {
        space: SpaceId::from_bytes([5; 16]),
        kind: LocatorKind::Message,
        seq: Seq(4),
        header_digest: HeaderDigest::from_bytes([8; 32]),
    };
    let plaintext = rtk_codec::to_vec(&target).unwrap();
    let cipher = AeadKey::from_bytes(Zeroizing::new([8; 32]));
    // The two previous writers used different text encodings and associated data.
    for (length, prefix) in [(22, b"ratatoskr.locator".as_slice()), (26, &[][..])] {
        let nonce = AeadNonce([length as u8; 12]);
        let mut sealed = nonce.0.to_vec();
        let aad = [prefix, &id.0].concat();
        sealed.extend(cipher.seal(&nonce, &aad, &plaintext).unwrap());
        let native = format!(
            "ratatoskr:loc/{}.{}",
            "A".repeat(length),
            data_encoding::BASE64URL_NOPAD.encode(&sealed)
        );
        let mut parsed = locator::parse(&native).unwrap();
        assert_eq!(old.open(&parsed).unwrap(), target);
        parsed.key_id.0[0] = 1;
        let other =
            locator::LocatorKey::from_sealed_control(parsed.key_id, Zeroizing::new([8; 32]));
        assert_eq!(
            other.open(&parsed).unwrap_err().outcome(),
            Outcome::NotVisible
        );
    }
    let current = old.seal(&target, &mut SeededRng::from_u64(178)).unwrap();
    let (nonce, body) = current.sealed.split_at(12);
    let decoded = cipher
        .open(&AeadNonce(nonce.try_into().unwrap()), &id.0, body)
        .unwrap();
    assert_eq!(decoded.as_slice(), plaintext);
}

#[test]
fn locators_resolve_locally_rotate_and_return_exact_outcomes() {
    let mut rng = SeededRng::from_u64(9);
    let mut keys = vec![locator::LocatorKey::generate(&mut rng)];
    let target = LocatorTarget {
        space: SpaceId::from_bytes([5; 16]),
        kind: LocatorKind::Message,
        seq: Seq(4),
        header_digest: HeaderDigest::from_bytes([8; 32]),
    };
    let loc = keys[0].seal(&target, &mut rng).unwrap();
    assert_eq!(locator::parse(&locator::native(&loc)).unwrap(), loc);
    let web = locator::web(&loc, &Origin::parse("https://broker.example").unwrap()).unwrap();
    assert_eq!(locator::parse(&web).unwrap(), loc);
    assert!(locator::web(&loc, &Origin::parse("wss://broker.example").unwrap()).is_err());
    assert_eq!(
        locator::parse(&web.replacen("https:", "wss:", 1))
            .unwrap_err()
            .outcome(),
        Outcome::NotVisible
    );
    let mut state = locator::TargetState {
        target: target.clone(),
        visible: true,
        burned: false,
        header_digest: target.header_digest,
        superseded: false,
    };
    assert_eq!(
        locator::resolve(&loc, &keys, &state).unwrap(),
        locator::Resolution::Resolved
    );
    locator::rotate(&mut keys, true, &mut rng).unwrap();
    assert_eq!(
        locator::resolve(&loc, &keys, &state).unwrap(),
        locator::Resolution::Resolved
    );
    assert!(locator::rotate(&mut keys, false, &mut rng).is_err());
    state.superseded = true;
    assert_eq!(
        locator::resolve(&loc, &keys, &state).unwrap(),
        locator::Resolution::Superseded
    );
    state.header_digest = HeaderDigest::from_bytes([0; 32]);
    assert_eq!(
        locator::resolve(&loc, &keys, &state).unwrap_err().outcome(),
        Outcome::TargetMismatch
    );
    state.burned = true;
    assert_eq!(
        locator::resolve(&loc, &keys, &state).unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    state.visible = false;
    assert_eq!(
        locator::resolve(&loc, &keys, &state).unwrap_err().outcome(),
        Outcome::NotVisible
    );
    assert_eq!(
        locator::resolve(&loc, &[], &state).unwrap_err().outcome(),
        Outcome::NotVisible
    );
}

#[test]
fn static_pages_and_reach_contracts() {
    let page = pages::locator_page();
    assert_eq!(
        page.body().as_slice(),
        pages::locator_page().body().as_slice()
    );
    for (key, val) in [
        ("referrer-policy", "no-referrer"),
        ("x-robots-tag", "noindex"),
        ("cache-control", "no-store"),
    ] {
        assert_eq!(page.headers()[key], val);
    }
    assert!(!page.headers().contains_key("set-cookie"));
    assert!(
        !std::str::from_utf8(page.body())
            .unwrap()
            .contains("<script")
    );
    assert!(!pages::supports(
        ReachClass::R0,
        LinkLevel::L1,
        rtk_links::LinkVerb::View
    ));
    assert!(pages::supports(
        ReachClass::R1,
        LinkLevel::L3,
        rtk_links::LinkVerb::View
    ));
    assert!(!pages::supports(
        ReachClass::R2,
        LinkLevel::L1,
        rtk_links::LinkVerb::JoinGuest
    ));
    assert!(pages::supports(
        ReachClass::R3,
        LinkLevel::L1,
        rtk_links::LinkVerb::JoinGuest
    ));
}

proptest::proptest! {
    #[test]
    fn parsers_reject_arbitrary_input_without_panicking(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..8192)) {
        let text = String::from_utf8_lossy(&bytes);
        let _ = PublicLinkUrl::parse(&text);
        let _ = Fragment::parse(&text);
        let _ = OpenUrl::parse(&text);
        let _ = locator::parse(&text);
        let _ = linkbox::parse_passphrase_header(&bytes);
        let (_, _, cert, provenance, fragment) = fixture();
        let _ = linkbox::open(&bytes, &fragment, None, &cert, provenance.link);
        let _ = rtk_links::dropbox::open_box(&bytes, &fragment, None, &cert, provenance.link);
        let _ = rtk_links::ticket::open_box(&bytes, &fragment, None, &cert, provenance.link);
    }
    #[test]
    fn url_builder_only_names_the_random_id(id in proptest::prelude::any::<[u8;16]>()) {
        let public = PublicLinkUrl::new(Origin::parse("https://broker.example").unwrap(),LinkId::from_bytes(id)).unwrap();
        proptest::prop_assert_eq!(PublicLinkUrl::parse(public.as_str()).unwrap(),public);
    }
}

#[test]
fn nested_ciphertext_overhead_never_exceeds_the_fetch_limit() {
    let (mut rng, signer, cert, mut provenance, fragment) = fixture();
    provenance.level = LinkLevel::L2;
    let pass = Passphrase::new("local size-bound test factor".into());
    let params = Argon2Params {
        memory_kib: 65536,
        ..Argon2Params::DEFAULT
    };
    let mut content = zeroize::Zeroizing::new(vec![7; linkbox::MAX_BOX_BYTES - 8192]);
    assert_eq!(
        linkbox::seal(
            &fragment,
            Some((&pass, params)),
            provenance.clone(),
            &content,
            &signer,
            &mut rng,
        )
        .unwrap_err()
        .outcome(),
        Outcome::Malformed
    );
    content.truncate(linkbox::MAX_BOX_BYTES - 16384);
    let ciphertext = linkbox::seal(
        &fragment,
        Some((&pass, params)),
        provenance.clone(),
        &content,
        &signer,
        &mut rng,
    )
    .unwrap();
    assert!(ciphertext.len() <= linkbox::MAX_BOX_BYTES);
    assert_eq!(
        linkbox::open(&ciphertext, &fragment, Some(&pass), &cert, provenance.link)
            .unwrap()
            .content,
        content
    );
}

#[test]
fn stock_age_and_openssl_open_the_documented_nested_format() {
    use std::{io::Write, process::Command};
    let (mut rng, signer, cert, mut provenance, fragment) = fixture();
    let directory = tempfile::tempdir().unwrap();
    let mut key = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    key.write_all(fragment.identity_text().as_bytes()).unwrap();
    let decrypt = |identity: &std::path::Path, ciphertext: &[u8]| {
        let mut input = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        input.write_all(ciphertext).unwrap();
        let output = Command::new("age")
            .arg("-d")
            .arg("-i")
            .arg(identity)
            .arg(input.path())
            .output()
            .expect("Go age CLI required for interop");
        assert!(output.status.success(), "age interoperability failed");
        zeroize::Zeroizing::new(output.stdout)
    };
    let text = b"R2 interoperable content";
    let pass = Passphrase::new("local test passphrase".into());
    let params = Argon2Params {
        memory_kib: 65536,
        ..Argon2Params::DEFAULT
    };
    for level in [LinkLevel::L1, LinkLevel::L2] {
        provenance.level = level;
        let factor = (level == LinkLevel::L2).then_some((&pass, params));
        let ciphertext = linkbox::seal(
            &fragment,
            factor,
            provenance.clone(),
            text,
            &signer,
            &mut rng,
        )
        .unwrap();
        let mut container = decrypt(key.path(), &ciphertext);
        if level == LinkLevel::L2 {
            let end = container.iter().position(|b| *b == b'\n').unwrap();
            let (params, salt) = linkbox::parse_passphrase_header(&container[..end]).unwrap();
            let output = Command::new("openssl")
                .args(["kdf", "-keylen", "32", "-kdfopt"])
                .arg(format!("pass:{}", pass.expose_secret()))
                .arg("-kdfopt")
                .arg(format!("hexsalt:{}", data_encoding::HEXLOWER.encode(&salt)))
                .arg("-kdfopt")
                .arg(format!("memcost:{}", params.memory_kib))
                .arg("-kdfopt")
                .arg(format!("iter:{}", params.passes))
                .args(["-kdfopt", "lanes:1", "-kdfopt", "threads:1", "ARGON2ID"])
                .output()
                .expect("OpenSSL with ARGON2ID required");
            assert!(
                output.status.success(),
                "OpenSSL 3.2 or newer is required for ARGON2ID: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let hex = zeroize::Zeroizing::new(
                String::from_utf8(output.stdout)
                    .unwrap()
                    .trim()
                    .replace(':', ""),
            );
            let raw =
                zeroize::Zeroizing::new(data_encoding::HEXUPPER.decode(hex.as_bytes()).unwrap());
            let encoded = zeroize::Zeroizing::new(
                bech32::encode(
                    "age-secret-key-",
                    bech32::ToBase32::to_base32(&raw.as_slice()),
                    bech32::Variant::Bech32,
                )
                .unwrap()
                .to_uppercase(),
            );
            let mut inner_key = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
            inner_key.write_all(encoded.as_bytes()).unwrap();
            container = decrypt(inner_key.path(), &container[end + 1..]);
        }
        assert!(container.starts_with(b"rtk-linkbox/1\n"));
        assert!(container.ends_with(text));
        assert_eq!(
            linkbox::open(
                &ciphertext,
                &fragment,
                factor.map(|f| f.0),
                &cert,
                provenance.link
            )
            .unwrap()
            .content
            .as_slice(),
            text
        );
    }
}

#[test]
fn provenance_binds_link_level_and_unknown_creator_before_content_release() {
    let (mut rng, signer, cert, provenance, fragment) = fixture();
    let boxed = linkbox::seal(
        &fragment,
        None,
        provenance.clone(),
        b"private snapshot",
        &signer,
        &mut rng,
    )
    .unwrap();
    let unverified = linkbox::decrypt(&boxed, &fragment, None).unwrap();
    assert_eq!(unverified.creator_hint(), (cert.principal, cert.device));
    assert!(
        unverified
            .verify(&cert, LinkId::from_bytes([99; 16]))
            .is_err()
    );
    let identity: age::x25519::Identity = fragment.identity_text().parse().unwrap();
    let mut false_level = provenance.clone();
    false_level.level = LinkLevel::L2;
    false_level.content_digest = rtk_crypto::sha256(b"private snapshot");
    let record =
        rtk_codec::to_vec(&rtk_proto::Signed::sign(false_level, &signer).unwrap()).unwrap();
    let mut container = b"rtk-linkbox/1\n".to_vec();
    container.extend_from_slice(&(record.len() as u32).to_be_bytes());
    container.extend(record);
    container.extend_from_slice(b"private snapshot");
    let hostile = age::encrypt(&identity.to_public(), &container).unwrap();
    assert!(linkbox::open(&hostile, &fragment, None, &cert, provenance.link).is_err());
    assert_eq!(
        linkbox::decrypt(&boxed, &fragment, None)
            .unwrap()
            .verify(&cert, provenance.link)
            .unwrap()
            .content
            .as_slice(),
        b"private snapshot"
    );
}
