mod common;

use std::fs;

use rtk_adapters::pty::{
    BRACKETED_PASTE_BEGIN, BRACKETED_PASTE_END, InjectionReceipt, ScreenPattern, ScreenState,
    TierCDecision, TierCEnvelope, TierCListing, TierCWrapper, frame_quoted_message,
    strip_terminal_controls,
};
use rtk_crypto::{KeyClass, SeededRng, Signature, SigningKey, sha256};
use rtk_types::{Timestamp, WakeLevel};

#[test]
fn whole_screen_matching_and_sanitized_framing_are_fail_closed() {
    let pattern = ScreenPattern::from_template("READY {{name}}>", 32).unwrap();
    assert!(pattern.matches("READY agent>").is_some());
    assert!(pattern.matches("noise READY agent>").is_none());
    assert!(pattern.matches("READY agent> extra").is_none());
    assert_eq!(strip_terminal_controls("a\x1b[31mred\x1b[0m\n✓"), "ared\n✓");
    let framed =
        frame_quoted_message(&common::text("hi\x1b[31m there", WakeLevel::Normal)).unwrap();
    assert!(framed.starts_with(BRACKETED_PASTE_BEGIN.as_bytes()));
    assert!(framed.ends_with(format!("{}\r", BRACKETED_PASTE_END).as_bytes()));
    let middle = &framed[BRACKETED_PASTE_BEGIN.len()..framed.len() - BRACKETED_PASTE_END.len() - 1];
    assert!(!middle.contains(&0x1b));
}

fn signed_wrapper() -> (TierCWrapper, tempfile::NamedTempFile) {
    let artifact = tempfile::NamedTempFile::new().unwrap();
    fs::write(artifact.path(), b"fake harness").unwrap();
    let envelope = TierCEnvelope::new("C", "token", "default").unwrap();
    let pattern = ScreenPattern::literal("READY\n").unwrap();
    let mut rng = SeededRng::from_u64(42);
    let signer = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let listing = TierCListing::sign(
        "fake",
        "1.0.0",
        sha256(b"fake harness"),
        envelope.clone(),
        pattern,
        Timestamp::from_millis(1),
        &signer,
    )
    .unwrap();
    let wrapper = TierCWrapper::new(listing, artifact.path(), envelope, WakeLevel::Normal).unwrap();
    (wrapper, artifact)
}

#[test]
fn screen_parser_never_panics_on_arbitrary_input() {
    use proptest::prelude::*;
    proptest!(|(template in "[ -~]{0,256}", screen in "[ -~\\n]{0,256}")| {
        let pattern = ScreenPattern::from_template(template, 64);
        if let Ok(pattern) = pattern {
            let _ = pattern.matches(&screen);
        }
    });
}

#[test]
fn tier_c_injects_only_at_idle_and_queues_refusals() {
    let (mut wrapper, _artifact) = signed_wrapper();
    let injected = wrapper
        .decide_for_screen("READY\n", &common::text("hello", WakeLevel::Normal))
        .unwrap();
    assert!(matches!(
        injected,
        TierCDecision::Injected {
            receipt: InjectionReceipt::WrittenToPty,
            ..
        }
    ));
    assert!(matches!(
        wrapper
            .decide(
                ScreenState::PartialInput,
                "READY\n",
                &common::text("later", WakeLevel::Normal)
            )
            .unwrap(),
        TierCDecision::Fallback { .. }
    ));
    assert!(matches!(
        wrapper
            .decide(
                ScreenState::PermissionPrompt,
                "READY\n",
                &common::text("later2", WakeLevel::Normal)
            )
            .unwrap(),
        TierCDecision::Fallback { .. }
    ));
    assert!(matches!(
        wrapper
            .decide(
                ScreenState::ConfirmationPrompt,
                "READY\n",
                &common::text("later3", WakeLevel::Normal)
            )
            .unwrap(),
        TierCDecision::Fallback { .. }
    ));
    assert!(matches!(
        wrapper
            .decide(
                ScreenState::Streaming,
                "READY\n",
                &common::text("later4", WakeLevel::Normal)
            )
            .unwrap(),
        TierCDecision::Fallback { .. }
    ));
    assert!(matches!(
        wrapper
            .decide_for_screen("different\n", &common::text("later5", WakeLevel::Normal))
            .unwrap(),
        TierCDecision::Fallback { .. }
    ));
    assert_eq!(wrapper.pending_len(), 5);
    assert_eq!(wrapper.pop_pending().as_deref(), Some("later"));
}

#[test]
fn tier_c_rejects_digest_mismatch_bad_signature_and_interrupt() {
    let (wrapper, artifact) = signed_wrapper();
    let listing = wrapper.listing().clone();
    fs::write(artifact.path(), b"changed harness").unwrap();
    assert!(matches!(
        TierCWrapper::new(
            listing.clone(),
            artifact.path(),
            wrapper.envelope().clone(),
            WakeLevel::Normal
        ),
        Err(rtk_adapters::AdapterError::ArtifactDigestMismatch)
    ));
    let mut bad_listing = listing;
    bad_listing.signatures[0].signature = Signature::from_bytes(&[0; 64]);
    assert!(matches!(
        bad_listing.verify(),
        Err(rtk_adapters::AdapterError::ListingSignatureInvalid)
    ));
    let mut rng = SeededRng::from_u64(44);
    let signer_a = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let signer_b = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let threshold_listing = TierCListing::sign_threshold(
        "fake",
        "1.0.0",
        sha256(b"threshold artifact"),
        TierCEnvelope::new("C", "token", "default").unwrap(),
        ScreenPattern::literal("READY\n").unwrap(),
        Timestamp::from_millis(2),
        2,
        &[&signer_a, &signer_b],
    )
    .unwrap();
    threshold_listing.verify().unwrap();
    let (wrapper, artifact) = signed_wrapper();
    assert!(matches!(
        TierCWrapper::new(
            wrapper.listing().clone(),
            artifact.path(),
            wrapper.envelope().clone(),
            WakeLevel::Interrupt
        ),
        Err(rtk_adapters::AdapterError::InterruptNotSupported)
    ));
}

#[test]
fn tier_e_data_never_claims_wake() {
    assert_eq!(
        rtk_adapters::skills::tier_e_skill().wake_tier,
        rtk_types::WakeTier::E
    );
    assert!(
        rtk_adapters::skills::tier_e_mcp_tools()
            .iter()
            .all(|tool| !tool.can_wake)
    );
}

#[cfg(feature = "pty")]
#[cfg(unix)]
#[test]
fn pty_fake_tui_receives_only_idle_injection() {
    let script = tempfile::NamedTempFile::new().unwrap();
    let script_body = b"printf 'READY\\n'\nread line\nprintf 'DONE\\n'\n";
    fs::write(script.path(), script_body).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(script.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let envelope = TierCEnvelope::new("C", "token", "default").unwrap();
    let mut rng = SeededRng::from_u64(43);
    let signer = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let listing = TierCListing::sign(
        "sh",
        "1.0.0",
        sha256(&fs::read("/bin/sh").unwrap()),
        envelope.clone(),
        ScreenPattern::literal("READY\n").unwrap(),
        Timestamp::from_millis(1),
        &signer,
    )
    .unwrap();
    let wrapper = TierCWrapper::new(listing, "/bin/sh", envelope, WakeLevel::Normal).unwrap();
    let mut session = wrapper
        .launch("/bin/sh", &[script.path().display().to_string()])
        .unwrap();
    let mut screen = String::new();
    for _ in 0..50 {
        screen.push_str(&session.read_available().unwrap());
        if screen.contains("READY") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(screen.contains("READY"));
    let no_write = session
        .inject_if_idle("PARTIAL", &common::text("blocked", WakeLevel::Normal))
        .unwrap();
    assert!(matches!(no_write, TierCDecision::Fallback { .. }));
    let write = session
        .inject_if_idle("READY\n", &common::text("hello", WakeLevel::Normal))
        .unwrap();
    assert!(matches!(write, TierCDecision::Injected { .. }));
    let _ = session.kill();
}
